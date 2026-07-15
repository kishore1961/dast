# Web Application Reconnaissance

← Back to [reconnaissance/](../README.md)

## Purpose

Domain, DNS, and network recon tell you *which hosts exist and what's listening*. Web
application recon zooms into the HTTP(S) layer of each live host and maps its **web attack
surface**: which URLs and paths exist, what technology stack powers them, what parameters
and APIs they expose, and how authentication works. This is where "there's a web server on
port 443" becomes "there's a Spring Boot admin actuator at `/actuator`, a GraphQL endpoint
at `/graphql`, and a login form that redirects through an OAuth provider."

## Relationship to the existing `attack_surface/` package (important)

This repo **already has** an `attack_surface/` package (`attack_surface/orchestration.py`)
that extracts forms, GET/POST parameters, cookies, endpoints, and JS surfaces **for a
single host**. That package is *deep* on one host.

**Web application recon is the layer above it.** Its job is *breadth*: discover the hosts,
virtual hosts, hidden paths, and parameters that `attack_surface/` should then be pointed
at. The division of labor:

```
  web_application recon  ──►  "here are 40 live hosts and 500 interesting URLs/paths"
        │                       (multi-host discovery — breadth)
        ▼   (per host / per URL)
  attack_surface.extract_all_attack_surfaces(host)   ── deep per-host extraction
        │                       (forms, params, cookies, endpoints, JS — depth)
        ▼
  zap.ZAPScanner + agentic testing
```

Some techniques overlap (both crawl, both fingerprint tech, both mine JS). That overlap is
intentional: recon does a *fast, wide* pass to decide **where to send** `attack_surface/`;
`attack_surface/` then does the *slow, thorough* extraction. Where a technique below is
already implemented in `attack_surface/`, the recon version should stay lightweight and
defer depth to that package. Cross-linked at the bottom.

## Passive vs Active

- **Passive:** reading a target's tech stack from response headers you already captured,
  or pulling historical URLs from the Wayback Machine (covered in
  [content_discovery/](../content_discovery/README.md)).
- **Active:** almost everything here — crawling, directory brute-forcing, parameter
  discovery, method probing — sends requests to the target.

## Techniques

| Technique | What it is | Why it matters (purpose) | P/A | Typical tools/methods | Output produced | Feeds downstream |
|---|---|---|---|---|---|---|
| **Live host / URL discovery** | Probe which discovered hosts actually serve HTTP(S) | Filters the raw host list down to real web targets | A | `httpx`, `httprobe` | Live URL list + status | Which hosts enter the pipeline |
| **HTTP(S) fingerprinting** | Capture status codes, headers, server banners, titles | Quick triage of what each host is (redirect, login, API, 403) | A | `httpx`, curl | Per-host HTTP profile | Prioritization; tech stack |
| **Tech-stack fingerprinting** | Identify CMS, framework, language, JS libs, server | Version+stack → known-CVE surface; guides targeted testing | P/A | `wappalyzer`, `whatweb`, header/JS analysis | `tech[]` per host | CVE correlation; enriches inventory |
| **Crawling / spidering** | Follow links to enumerate reachable pages | Builds the URL map that everything else works from | A | `katana`, `hakrawler`, ZAP spider | URL/link graph | Feeds `attack_surface/` targets |
| **robots.txt / sitemap / security.txt** | Read well-known files | They *advertise* hidden paths, sitemaps, and security contacts | P | HTTP GET | Disclosed paths + contacts | New URLs; contact for scope |
| **Directory & file brute-force** | Guess hidden paths, backups, admin panels | Finds unlinked `/admin`, `.bak`, `config.php~`, dashboards | A | `feroxbuster`, `ffuf`, `gobuster` | Hidden path list | High-value URLs → pipeline |
| **Parameter discovery** | Find hidden GET/POST params a page accepts | Hidden params are where injection/IDOR/mass-assignment hide | A | `arjun`, `paramspider`, `x8` | Param names per URL | Params → `attack_surface/` + agentic |
| **API endpoint discovery** | Find REST/GraphQL/SOAP endpoints + schemas | APIs are a large, often under-tested attack surface | A | Swagger/OpenAPI fetch, GraphQL introspection, `kiterunner` | API routes + schema | API-specific testing |
| **JS file analysis / endpoint mining** | Parse bundled JS for routes, params, secrets | JS leaks internal endpoints and API keys not linked anywhere | P/A | `LinkFinder`, `getJS`, `nuclei` js templates | Endpoints + secrets from JS | New URLs; secrets → cloud/leaks |
| **Cookie / session enumeration** | Catalog cookies, flags, session mechanics | Reveals session tech and missing `Secure`/`HttpOnly` flags | A | HTTP inspection | Cookie inventory | `attack_surface/` cookie testing |
| **HTTP method enumeration** | Discover allowed verbs (OPTIONS/TRACE/PUT/DELETE) | Dangerous methods (PUT, TRACE) can be direct findings | A | `OPTIONS` requests, `nmap http-methods` | Allowed-methods per URL | Method-based findings |
| **Virtual-host enumeration** | Find vhosts served by the same IP via `Host` header | One IP can serve many apps; vhosts hide extra surface | A | `ffuf -H Host`, `gobuster vhost` | Vhost list | More hosts → pipeline |
| **Auth-flow discovery** | Map login, SSO, OAuth/OIDC endpoints | Auth is the highest-value target; you must know its shape | A | Manual + crawl of `/login`, `.well-known/` | Auth endpoint map | Auth testing; agentic context |
| **Error / stack-trace fingerprinting** | Trigger errors to leak framework/version/paths | Verbose errors leak stack, versions, internal paths | A | Malformed requests | Error signatures | Tech confirmation; findings |
| **CMS-specific enum** | Enumerate WordPress plugins/themes, Drupal modules, etc. | CMS plugins are a huge, versioned CVE surface | A | `wpscan`, `droopescan` | Plugin/theme/version list | CVE correlation |
| **Third-party integration mapping** | Identify analytics, payment, chat, tag managers | Third-party scripts expand the trust/supply-chain surface | P | JS/DOM inspection | Integration list | Supply-chain assessment |
| **WAF fingerprinting** | Identify the WAF product in front of the app | Determines evasion needs and explains blocked results | A | `wafw00f` | WAF label | Scan tuning; agentic context |

## What this feeds downstream

- **Live URLs, hidden paths, discovered params, and API routes** are the *direct input* to
  `attack_surface.extract_all_attack_surfaces()` — recon decides the targets, that package
  extracts the testable surfaces, ZAP scans them, and the agentic layer attacks them.
- **Tech stack + CMS + version data** enriches the inventory's `tech[]` and drives CVE
  correlation.
- **Secrets mined from JS** are handed to [cloud_thirdparty/](../cloud_thirdparty/README.md)
  and the leaks tracker.
- **WAF presence** is recorded so the agentic stage's memory knows a WAF is in play.

## Planned module layout (future code)

```
web_application/
├── __init__.py
├── http_probe.py         # live-host detection + HTTP fingerprint (httpx-style)
├── tech_fingerprint.py   # CMS/framework/lib/server identification
├── crawler.py            # lightweight breadth crawl (defers depth to attack_surface/)
├── wellknown.py          # robots.txt / sitemap.xml / security.txt
├── content_bruteforce.py # directory & file brute-forcing
├── param_discovery.py    # hidden parameter mining
├── api_discovery.py      # REST/GraphQL/SOAP + Swagger/OpenAPI + introspection
├── js_recon.py           # JS endpoint & secret mining (lightweight; attack_surface/ does depth)
├── methods_vhosts.py     # HTTP method + virtual-host enumeration
└── waf_detect.py         # WAF fingerprinting
```

Writes to `Output/<hostname>/recon/web_application/*.json`.

## Legal & scope caution

Nearly everything here is **active** — crawling, brute-forcing, and parameter/method
probing send many requests and can trip rate limits, WAFs, or alerting. Throttle
appropriately and only run against in-scope hosts. Directory brute-forcing in particular
can be noisy and, against fragile targets, disruptive — tune wordlists and concurrency.

## Related

- **`attack_surface/`** (repo package, `attack_surface/README.md`) — the deep per-host
  extractor this recon domain feeds. Avoid duplicating its depth here.
- [content_discovery/](../content_discovery/README.md) — passive URL sources (Wayback,
  dorks) that complement active crawling.
- [network_infrastructure/](../network_infrastructure/README.md) — supplies the live web
  ports/hosts this domain profiles.
