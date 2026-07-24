# Web Application Reconnaissance

← Back to [reconnaissance/](../README.md) · design rationale & the plan this was built from: [plan.md](plan.md)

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

**What `--only-passive` actually allows in this domain:** unlike DNS/OSINT-style passive
recon (zero packets to the target at all), a web application can't be fingerprinted
without loading it at least once — so "passive" here means *the single unavoidable
baseline homepage fetch (`http_probe`), plus analysis of that one response*, and nothing
beyond it. Concretely, under `--only-passive`: `http_probe` runs (one GET to `/`);
`tech_fingerprint` runs but only pattern-matches the already-fetched homepage (its
favicon fetch and any external tool invocation are skipped — both are genuine extra
requests); `cookies` and `third_party` run on already-captured data only; every other
technique (including `wellknown`, which sends 3 *additional* requests for robots.txt/
security.txt/sitemap.xml, so it doesn't qualify) is skipped entirely. In practice, a
`--only-passive` run sends **exactly one HTTP request total** — verify this yourself via
the `request_count` field in the consolidated JSON output, or `ctx.request_count` if
calling into the module directly.

## Techniques

Every technique follows the **hybrid tool-optional model**: try its Primary tool, then
Alternatives, then an always-available Python fallback — see
[Tools & installation](#tools--installation) and [reconnaissance/tools.md](../tools.md) for
the full per-tool install commands and the `httpx`-collision note.

| # | Technique | What it is | Why it matters (purpose) | P/A | Primary → Alt → Python fallback | Output produced | Feeds downstream |
|---|---|---|---|---|---|---|---|
| 1 | **Live host / URL discovery** | Probe which discovered hosts actually serve HTTP(S) | Filters the raw host list down to real web targets | A | PD `httpx` → `httprobe` → async `httpx`(lib)/`requests` probe | Live URL list + status | Which hosts enter the pipeline |
| 2 | **HTTP(S) + tech-stack fingerprinting** | Capture status/headers/banners/titles; identify CMS, framework, JS libs, server | Quick triage + version→CVE surface; guides targeted testing | P/A | `webanalyze` → `whatweb`/`nuclei`(tech) → regex (`TECH_PATTERNS`) + favicon `mmh3` hash | Per-host HTTP profile + `tech[]` | Prioritization; CVE correlation |
| 3 | **Crawling / spidering** | Follow links to enumerate reachable pages | Builds the URL map everything else works from | A | `katana` → `hakrawler`/`gau`(passive)/ZAP spider → BFS crawler (`requests`+`bs4`, `playwright` for JS) | URL/link graph | Feeds `attack_surface/` targets |
| 4 | **robots.txt / sitemap / security.txt** | Read well-known files | They *advertise* hidden paths, sitemaps, and security contacts | P | — → — → direct fetch + parse (`requests`) | Disclosed paths + contacts | New URLs; contact for scope |
| 5 | **Directory & file brute-force** | Guess hidden paths, backups, admin panels | Finds unlinked `/admin`, `.bak`, `config.php~`, dashboards | A | `ffuf` → `feroxbuster`/`gobuster`/`dirsearch` → threaded `requests` + bundled wordlist + soft-404 calibration | Hidden path list | High-value URLs → pipeline |
| 6 | **Parameter discovery** | Find hidden GET/POST params a page accepts | Hidden params are where injection/IDOR/mass-assignment hide | A | `arjun` → `x8`/`paramspider`(passive) → mine forms/links/JS + reflection probe | Param names per URL | Params → `attack_surface/` + agentic |
| 7 | **API / GraphQL discovery** | Find REST/GraphQL/SOAP endpoints + schemas | APIs are a large, often under-tested attack surface | A | `kiterunner` → `graphw00f`/`clairvoyance`/`nuclei`(exposures) → fetch `/swagger.json`,`/openapi.json`,`/graphql`+introspection | API routes + schema | API-specific testing |
| 8 | **JS file analysis / endpoint mining** | Parse bundled JS for routes, params, secrets | JS leaks internal endpoints and API keys not linked anywhere | P/A | `LinkFinder` → `SecretFinder`/`subjs`/`trufflehog` → fetch JS + regex (`SECRET_PATTERNS` + endpoint regex) | Endpoints + secrets from JS | New URLs; secrets → cloud/leaks |
| 9 | **Cookie / session enumeration** | Catalog cookies, flags, session mechanics | Reveals session tech and missing `Secure`/`HttpOnly` flags | A | — → — → `Set-Cookie` inspection (adapts `extract_cookies_surface`) | Cookie inventory | `attack_surface/` cookie testing |
| 10 | **HTTP method enumeration** | Discover allowed verbs (OPTIONS/TRACE/PUT/DELETE) | Dangerous methods (PUT, TRACE) can be direct findings | A | `nmap`(http-methods) → PD `httpx -x` → `OPTIONS`+per-verb probe (`requests`) | Allowed-methods per URL | Method-based findings |
| 11 | **Virtual-host enumeration** | Find vhosts served by the same IP via `Host` header | One IP can serve many apps; vhosts hide extra surface | A | `ffuf -H Host` → `gobuster vhost` → `Host`-header fuzz vs baseline (`requests`) | Vhost list | More hosts → pipeline |
| 12 | **Auth-flow discovery** | Map login, SSO, OAuth/OIDC endpoints | Auth is the highest-value target; you must know its shape | A | — → `nuclei`(oauth) → `.well-known` fetch + `extract_auth_endpoints`/`AUTH_PATTERNS` | Auth endpoint map | Auth testing; agentic context |
| 13 | **Error / stack-trace fingerprinting** | Trigger errors to leak framework/version/paths | Verbose errors leak stack, versions, internal paths | A | — → `nuclei`(exposures) → malformed requests + stack-signature regex | Error signatures | Tech confirmation; findings |
| 14 | **CMS-specific enum** | Enumerate WordPress plugins/themes, Drupal modules, etc. | CMS plugins are a huge, versioned CVE surface | A | `wpscan` → `droopescan`/`joomscan`/`CMSeek`/`nuclei`(cms) → path+version probe (`requests`) | Plugin/theme/version list | CVE correlation |
| 15 | **Third-party integration mapping** | Identify analytics, payment, chat, tag managers | Third-party scripts expand the trust/supply-chain surface | P | `webanalyze` → `retire.js` → DOM/JS external-host extraction + classification | Integration list | Supply-chain assessment |
| 16 | **WAF fingerprinting** | Identify the WAF product in front of the app | Determines evasion needs and explains blocked results | A | `wafw00f` → `nuclei`(waf) → header/block-page signature check | WAF label | Scan tuning; agentic context |
| 17 | **Screenshotting** | Capture a rendered screenshot of each live host | Fast visual triage across many hosts (login pages, dashboards, defaults) | A | `gowitness` → `aquatone`/`EyeWitness` → `playwright`/`patchright` headless capture | Screenshot per host | Report/triage; prioritization |

## Tools & installation

Full per-tool install commands, the passive/active tag, and which tools are already
installed in a given environment live in the shared registry:
**[reconnaissance/tools.md](../tools.md#4-web-application--full-tool-tables)**. That file
also documents the **`httpx` name collision** (the Python `httpx` library's CLI vs.
ProjectDiscovery's `httpx` prober) — read it before wiring any code to a tool literally
named `httpx`.

You do not need to install anything to run this system: every technique has a pure-Python
fallback (`requests`/`bs4`/`httpx`-library/`playwright`) that runs with zero external
tools. Installing tools from the registry strengthens results automatically — no code
changes required, `reconnaissance.tools.registry.ToolRegistry` detects them at runtime.

## Architecture & how to run

```
reconnaissance/
├── _config.py, _helpers.py, _storage.py, models.py   # shared across all recon domains
├── tools/{catalog.py, registry.py}                     # the hybrid tool-optional engine
└── web_application/
    ├── orchestrator.py   # run_web_recon(): dependency-ordered, concurrent, isolated
    ├── context.py         # WebReconContext: shared HTTP session + cross-technique state
    ├── cli.py, __main__.py
    ├── _patterns.py
    ├── wordlists/common-lite.txt
    └── techniques/        # one module per technique (#1-17), uniform run(ctx)->dict contract
```

**Run it:**

```bash
python -m reconnaissance.web_application --target http://testfire.net/
python -m reconnaissance.web_application --target http://testfire.net/ --only-passive
python -m reconnaissance.web_application --target http://testfire.net/ --techniques http_probe,tech_fingerprint,waf_detect
python -m reconnaissance.web_application --target http://testfire.net/ --concurrency 5 --http-timeout 15
```

**How it works:**
- Each technique module declares `NAME`, `PASSIVE`, `DEPENDS_ON`, `TOOLS` and exposes
  `run(ctx) -> dict`. The orchestrator topologically sorts by `DEPENDS_ON` (e.g. `crawler`
  feeds `param_discovery`/`js_recon`/`api_discovery`; `tech_fingerprint` feeds `cms_enum`),
  then runs independent techniques concurrently in a thread pool.
- A failure in one technique is caught and logged — it never aborts the run (same pattern
  as `attack_surface/orchestration.py`'s `_run_safe`).
- **Scope guard**: every active request is checked against an in/out-of-scope allowlist
  before sending (fail-closed). `--only-passive` skips every technique tagged `PASSIVE =
  False` entirely — zero touches to the target.
- **Politeness**: concurrency cap, per-request timeout, retry, and User-Agent are set in
  `_config.py` (env-overridable — see below) and applied through one shared HTTP session.
- **Telemetry**: `request_count` (a real `ReconResult` field, included in `to_dict()` and
  printed in the CLI summary) records how many HTTP requests the run actually sent — the
  web-domain counterpart to `domain_dns`/`certificates_identity`'s `query_count`. Under
  `--only-passive` it settles at exactly 1 (the single baseline `http_probe` GET).
- **Output**: `Output/<hostname>/recon/web_application/<technique>.json` per technique, plus
  a consolidated `Output/<hostname>/recon/web_application.json` — shaped
  (`urls[]`/`tech[]`/`endpoints[]`/`params[]`/`findings[]`) to merge into the
  `asset_inventory.json` schema defined in
  [aggregation_correlation/README.md](../aggregation_correlation/README.md).

**Env knobs** (see repo-root `.env.example`): `RECON_CONCURRENCY`, `RECON_WORDLIST_DIR`,
`RECON_HTTP_TIMEOUT`, `RECON_USER_AGENT`, `HTTPX_PD_BIN` (disambiguates the `httpx`
collision — see `tools.md` §2). The `--http-timeout` CLI flag is threaded straight into
`run_web_recon(..., http_timeout=)` per call — it does **not** mutate the module-level
`_config` global, so repeated in-process calls (e.g. `recon.py`, the `bench/` harness)
can't contaminate each other's timeout.

## What this feeds downstream

- **Live URLs, hidden paths, discovered params, and API routes** are the *direct input* to
  `attack_surface.extract_all_attack_surfaces()` — recon decides the targets, that package
  extracts the testable surfaces, ZAP scans them, and the agentic layer attacks them.
- **Tech stack + CMS + version data** enriches the inventory's `tech[]` and drives CVE
  correlation.
- **Secrets mined from JS** are handed to [cloud_thirdparty/](../cloud_thirdparty/README.md)
  and the leaks tracker.
- **WAF presence** is recorded so the agentic stage's memory knows a WAF is in play.

## Module layout (implemented)

```
web_application/
├── __init__.py
├── __main__.py            # `python -m reconnaissance.web_application`
├── cli.py                 # argument parsing
├── orchestrator.py        # run_web_recon(): dependency order + concurrency + isolation
├── context.py             # WebReconContext: shared session/config/registry/state
├── _patterns.py           # web-specific regexes, extends attack_surface/_patterns.py
├── wordlists/common-lite.txt
└── techniques/
    ├── http_probe.py          # #1
    ├── tech_fingerprint.py    # #2 (+ favicon mmh3 hash)
    ├── crawler.py             # #3
    ├── wellknown.py           # #4
    ├── content_bruteforce.py  # #5 (+ soft-404 calibration)
    ├── param_discovery.py     # #6
    ├── api_discovery.py       # #7
    ├── js_recon.py            # #8
    ├── cookies.py             # #9
    ├── methods.py             # #10
    ├── vhosts.py               # #11
    ├── auth_flow.py            # #12
    ├── error_fingerprint.py    # #13
    ├── cms_enum.py             # #14
    ├── third_party.py          # #15
    ├── waf_detect.py           # #16
    └── screenshot.py           # #17
```

Writes to `Output/<hostname>/recon/web_application/*.json` (+ consolidated
`web_application.json`). Shared infra (`_config.py`, `_helpers.py`, `_storage.py`,
`models.py`, `tools/`) lives one level up in `reconnaissance/` — see
[reconnaissance/README.md §6](../README.md#6-planned-future-code-layout).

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
