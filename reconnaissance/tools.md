# Reconnaissance Tool Registry

← Back to [reconnaissance/](README.md)

Shared, module-wide catalog of the external tools and Python fallbacks each recon domain
can use. Any recon sub-package (`web_application/`, and future `domain_dns/`,
`network_infrastructure/`, etc.) should consult this file — and its machine-readable twin,
`reconnaissance/tools/catalog.py` — rather than hardcoding tool names inline.

## 1. Purpose & how this is used

Every technique in this module follows a **hybrid, tool-optional** model (see
[web_application/README.md](web_application/README.md#architecture--how-to-run)):

1. At runtime, `reconnaissance.tools.registry.ToolRegistry` checks whether a technique's
   **primary** external tool is installed (`shutil.which` + an optional version probe).
2. If not, it tries the listed **alternatives**, in order.
3. If none are installed, it runs the technique's **Python fallback** — pure-`requests`/
   `bs4`/`httpx`-library/`playwright` code that ships with this repo, so every technique
   *always* produces a result, just with less depth than the dedicated tool would give.

`reconnaissance/tools/catalog.py` is the machine-readable version of the tables below —
one dict per technique with `primary`, `alternatives`, `fallback`, `passive`, and an
`install` hint per tool. The registry reads that catalog; this file is the human-readable
reference kept in sync with it (see [Deliverable 7 accuracy check] — every tool listed here
must also appear in `catalog.py`, and vice versa).

## 2. The `httpx` collision — read this before wiring any `httpx` tool call

**Two completely different tools share the name `httpx` on this machine (and often
elsewhere):**

| | Python `httpx` library's CLI | ProjectDiscovery `httpx` prober |
|---|---|---|
| What it is | A general-purpose HTTP client CLI, installed as a side effect of `pip install httpx` | A purpose-built recon tool for probing many hosts and reporting status/title/tech |
| Where it lives here | `/home/kishore/miniconda3/bin/httpx` (found first on `PATH`) | Would be at `~/go/bin/httpx` if installed (**not installed in this env**) |
| `--help` banner | `HTTPX 🦋 — A next generation HTTP client.` | `httpx is a fast and multi-purpose HTTP toolkit...` |
| Safe to treat as the recon prober? | **No** | Yes |

**Consequence:** never assume `shutil.which("httpx")` found the ProjectDiscovery prober.
`ToolRegistry` disambiguates by:
- preferring an explicit `HTTPX_PD_BIN` env override if set,
- otherwise checking `~/go/bin/httpx` directly,
- otherwise running `httpx -version`-style probing and matching PD's banner text before
  ever treating a found `httpx` binary as the prober,
- falling back to the Python implementation whenever the check is inconclusive.

If you `go install github.com/projectdiscovery/httpx/cmd/httpx@latest`, set
`HTTPX_PD_BIN=$HOME/go/bin/httpx` (or ensure `~/go/bin` precedes the conda path on `PATH`)
so the registry picks up the real prober.

## 3. Legend

- **Type** — `CLI` (external binary), `Python` (library/fallback shipped in this repo),
  `API` (remote service, may need a key).
- **P/A** — Passive (no packets to target) / Active (touches the target directly).
- **Role** — `Primary` (best choice when installed) / `Alt` (fallback external tool) /
  `Fallback` (always-available pure-Python implementation, no install required).
- **Here** — ✓ if detected installed in this repo's dev environment as of this build;
  “—” if not. This column is a point-in-time snapshot, not a guarantee — `ToolRegistry`
  always re-checks at runtime. For `API`-type tools (Shodan/Censys, §7 technique 11)
  there's no binary to detect — "Here" instead means "the required env var(s) are set,"
  checked via `ToolRegistry.is_available()`'s `type == "api"` branch rather than
  `shutil.which`.

## 4. Web Application — full tool tables

One table per technique (matches `web_application/README.md`'s numbering).

### 1. Live-host + HTTP fingerprint
| Tool | Type | Install | P/A | Role | Here | Notes |
|---|---|---|---|---|---|---|
| ProjectDiscovery `httpx` | CLI | `go install github.com/projectdiscovery/httpx/cmd/httpx@latest` | A | Primary | — | See §2 collision note; set `HTTPX_PD_BIN`. |
| `httprobe` | CLI | `go install github.com/tomnomnom/httprobe@latest` | A | Alt | — | Simple alive-check only, no fingerprint. |
| Python `httpx`(async)/`requests` | Python | bundled (`httpx`, `requests` in `pyproject.toml`) | A | Fallback | ✓ | Threaded/async GET + status/title/header capture. |

### 2. Tech-stack fingerprint
| Tool | Type | Install | P/A | Role | Here | Notes |
|---|---|---|---|---|---|---|
| `webanalyze` (Wappalyzer port) | CLI | `go install github.com/rverton/webanalyze/cmd/webanalyze@latest` | P/A | Primary | — | Needs `-update` for its fingerprint DB. |
| `whatweb` | CLI | `apt install whatweb` / `gem install whatweb` | A | Alt | — | Ruby-based, large plugin set. |
| `nuclei` (`-tags tech`) | CLI | `go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest` | A | Alt | ✓ (binary only — templates missing) | Run `nuclei -update-templates` before use. |
| Regex + favicon hash (Python) | Python | bundled + `mmh3` (new dep) | P/A | Fallback | ✓ (mmh3 to add) | Reuses `attack_surface._patterns.TECH_PATTERNS`; favicon `mmh3` hash = Shodan-style asset fingerprint. |

### 3. Crawl / spider
| Tool | Type | Install | P/A | Role | Here | Notes |
|---|---|---|---|---|---|---|
| `katana` | CLI | `go install github.com/projectdiscovery/katana/cmd/katana@latest` | A | Primary | — | JS-aware crawler, best breadth. |
| `hakrawler` / `gospider` | CLI | `go install github.com/hakluke/hakrawler@latest` | A | Alt | — | Lighter-weight crawlers. |
| `gau` | CLI | already `go install`ed | P | Alt (passive) | ✓ | Pulls historical URLs (Wayback/CommonCrawl/OTX) — passive, complements active crawl. |
| ZAP spider (`attack_surface/discovery.py`) | Python/API | requires local ZAP daemon | A | Alt | repo-dependent | Reuses `zap_spider()`/`run_discovery()` already in this repo. |
| BFS crawler (`requests`+`bs4`, `playwright` for JS pages) | Python | bundled | A | Fallback | ✓ | Same-origin BFS, depth-limited, dedups via `_helpers`. |

### 4. robots.txt / sitemap.xml / security.txt
| Tool | Type | Install | P/A | Role | Here | Notes |
|---|---|---|---|---|---|---|
| Direct fetch + parse | Python | bundled (`requests`) | P | Fallback (only option) | ✓ | No dedicated tool needed — three GET requests + parsing. |

### 5. Directory & file brute-force
| Tool | Type | Install | P/A | Role | Here | Notes |
|---|---|---|---|---|---|---|
| `ffuf` | CLI | already `go install`ed | A | Primary | ✓ | Fast, supports filtering by size/status for soft-404 handling. |
| `feroxbuster` | CLI | `cargo install feroxbuster` | A | Alt | — | Recursive by default. |
| `gobuster dir` | CLI | `go install github.com/OJ/gobuster/v3@latest` | A | Alt | — | |
| `dirsearch` | Python(CLI) | `pip install dirsearch` | A | Alt | — | |
| Threaded `requests` + bundled wordlist | Python | bundled (`web_application/wordlists/common-lite.txt`) | A | Fallback | ✓ | Includes soft-404/wildcard calibration (baseline random-path response) before brute-forcing. |

### 6. Parameter discovery
| Tool | Type | Install | P/A | Role | Here | Notes |
|---|---|---|---|---|---|---|
| `arjun` | CLI | `pip install arjun` | A | Primary | — | Purpose-built hidden-param finder. |
| `x8` | CLI | `cargo install x8` | A | Alt | — | Rust, fast. |
| `paramspider` | Python(CLI) | `pip install paramspider` | P | Alt (passive) | — | Mines params from archived URLs. |
| Mine forms/links/JS + reflection probe | Python | bundled | A | Fallback | ✓ | Extracts candidate names from crawl+JS results, probes reflection/behavior change. |

### 7. API / GraphQL discovery
| Tool | Type | Install | P/A | Role | Here | Notes |
|---|---|---|---|---|---|---|
| `kiterunner` | CLI | see project releases | A | Primary | — | API-route brute-forcer with route wordlists. |
| `graphw00f` | Python(CLI) | `pip install graphw00f` (or clone) | A | Alt | — | GraphQL engine fingerprinting. |
| `clairvoyance` | Python(CLI) | `pip install clairvoyance` | A | Alt | — | GraphQL schema recovery when introspection is disabled. |
| `nuclei` (`-tags exposures`) | CLI | as above | A | Alt | ✓ (needs templates) | Flags exposed Swagger/API docs. |
| Direct fetch + introspection query | Python | bundled | A | Fallback | ✓ | Tries common paths (`/swagger.json`, `/openapi.json`, `/graphql` + introspection POST). |

### 8. JS endpoint & secret mining
| Tool | Type | Install | P/A | Role | Here | Notes |
|---|---|---|---|---|---|---|
| `LinkFinder` | Python(CLI) | clone + `pip install -r requirements.txt` | P/A | Primary | — | Regex-based JS endpoint extraction. |
| `SecretFinder` | Python(CLI) | clone (LinkFinder fork) | P/A | Alt | — | Secret-focused variant. |
| `subjs` / `getJS` | CLI | `go install` | A | Alt | — | JS URL collectors, feed into LinkFinder-style analysis. |
| `trufflehog` | CLI | `pip install trufflehog` / release binary | P | Alt | — | Entropy+regex secret scanning, can run on fetched JS. |
| Fetch + regex (Python) | Python | bundled | P/A | Fallback | ✓ | Reuses `attack_surface._patterns.SECRET_PATTERNS`; endpoint regex added in `web_application/_patterns.py`. |

### 9. Cookie / session enumeration
| Tool | Type | Install | P/A | Role | Here | Notes |
|---|---|---|---|---|---|---|
| `Set-Cookie` inspection | Python | bundled (`requests`) | A | Fallback (only option) | ✓ | Adapts `attack_surface.extractors_original.extract_cookies_surface` logic; flags missing `Secure`/`HttpOnly`/`SameSite`. |

### 10. HTTP method enumeration
| Tool | Type | Install | P/A | Role | Here | Notes |
|---|---|---|---|---|---|---|
| `nmap --script http-methods` | CLI | already installed | A | Primary | ✓ | |
| PD `httpx -x` | CLI | see §1 | A | Alt | — | Method-probing flag. |
| Per-verb probe (Python) | Python | bundled (`requests`) | A | Fallback | ✓ | `OPTIONS` + explicit GET/POST/PUT/DELETE/TRACE/PATCH probes, compares response codes. |

### 11. Virtual-host enumeration
| Tool | Type | Install | P/A | Role | Here | Notes |
|---|---|---|---|---|---|---|
| `ffuf -H "Host: FUZZ.target"` | CLI | already installed | A | Primary | ✓ | |
| `gobuster vhost` | CLI | as above | A | Alt | — | |
| `Host`-header fuzz (Python) | Python | bundled | A | Fallback | ✓ | Compares response size/hash against a baseline unknown-vhost response. |

### 12. Auth-flow discovery
| Tool | Type | Install | P/A | Role | Here | Notes |
|---|---|---|---|---|---|---|
| `nuclei` (`-tags oauth,exposures`) | CLI | as above | A | Alt | ✓ (needs templates) | |
| `.well-known` fetch + pattern match | Python | bundled | A | Fallback (only real option) | ✓ | Fetches `/.well-known/openid-configuration`; reuses `attack_surface.extractors_owasp.extract_auth_endpoints` (:804) and `_patterns.AUTH_PATTERNS`. |

### 13. Error / stack-trace fingerprinting
| Tool | Type | Install | P/A | Role | Here | Notes |
|---|---|---|---|---|---|---|
| `nuclei` (`-tags exposures,misconfig`) | CLI | as above | A | Alt | ✓ (needs templates) | |
| Malformed-request diffing (Python) | Python | bundled | A | Fallback (only real option) | ✓ | Sends bad input to trigger errors; regex-matches known stack-trace signatures per framework. |

### 14. CMS-specific enumeration
| Tool | Type | Install | P/A | Role | Here | Notes |
|---|---|---|---|---|---|---|
| `wpscan` | CLI | `gem install wpscan` | A | Primary (WordPress) | — | Needs API token for full vuln DB. |
| `droopescan` | Python(CLI) | `pip install droopescan` | A | Alt (Drupal/Silverstripe) | — | |
| `joomscan` | Perl(CLI) | clone from GitHub | A | Alt (Joomla) | — | |
| `CMSeek` | Python(CLI) | clone from GitHub | A | Alt (multi-CMS) | — | |
| `nuclei` (`-tags cms`) | CLI | as above | A | Alt | ✓ (needs templates) | |
| Path+version probe (Python) | Python | bundled | A | Fallback | ✓ | WP/Drupal/Joomla marker-path + `readme.html`/`CHANGELOG.txt` version probe. |

### 15. Third-party integration mapping
| Tool | Type | Install | P/A | Role | Here | Notes |
|---|---|---|---|---|---|---|
| `webanalyze`/Wappalyzer | CLI | see technique 2 | P | Primary | — | Shares data with tech fingerprinting. |
| `retire.js` | CLI(node) | `npm install -g retire` | P | Alt | — | Focused on outdated JS libraries. |
| DOM/JS external-host extraction (Python) | Python | bundled | P | Fallback | ✓ | Classifies external `src`/`href` hosts (analytics, payments, chat, CDNs) via a domain-category list. |

### 16. WAF fingerprint
| Tool | Type | Install | P/A | Role | Here | Notes |
|---|---|---|---|---|---|---|
| `wafw00f` | CLI | already installed | A | Primary | ✓ | |
| `nuclei` (`-tags waf`) | CLI | as above | A | Alt | ✓ (needs templates) | |
| Header/block-page signature check (Python) | Python | bundled | A | Fallback | ✓ | Sends a benign + a mildly malicious probe, compares status/headers/body against known WAF signatures. |

### 17. Screenshotting *(added — see plan §7)*
| Tool | Type | Install | P/A | Role | Here | Notes |
|---|---|---|---|---|---|---|
| `gowitness` | CLI | `go install github.com/sensepost/gowitness@latest` | A | Primary | — | Chromium-based batch screenshotting + report. |
| `aquatone` | CLI | release binary | A | Alt | — | |
| `EyeWitness` | Python(CLI) | clone + `setup.sh` | A | Alt | — | |
| `playwright`/`patchright` headless capture | Python | already in `pyproject.toml` | A | Fallback | ✓ | Reuses the same browser engine `attack_surface/discovery.py` already depends on. |

## 5. Domain & DNS — full tool tables

One table per technique (matches `domain_dns/README.md`'s numbering).

### 1. Subdomain enum (passive)
| Tool | Type | Install | P/A | Role | Here | Notes |
|---|---|---|---|---|---|---|
| crt.sh JSON API | API | none — plain `requests.get()` | P | Primary | ✓ (no install) | `https://crt.sh/?q=%25.<domain>&output=json`. Can be slow (30s+) on large/high-traffic domains — needs a generous timeout and graceful degradation, not a hard dependency. |
| `subfinder` | CLI | already `go install`ed | P | Alt | ✓ | Passive-source aggregator; some sources need API keys for full coverage, works keyless too. |
| Optional: SecurityTrails/PassiveTotal/DNSDB (historical DNS) | API | needs an API key | P | Alt (best-effort) | — | Folded into this technique rather than a separate module — skipped gracefully if no key is configured via env. |

### 2. Subdomain enum (brute-force)
| Tool | Type | Install | P/A | Role | Here | Notes |
|---|---|---|---|---|---|---|
| `puredns` | CLI | `go install github.com/d3mondev/puredns/v2@latest` | A | Primary | — | Wraps `massdns`, handles wildcard filtering itself. |
| `massdns` | CLI | build from source (see project README) | A | Alt | — | Very fast raw resolver, needs a wordlist + resolver list. |
| `amass` (active mode) | CLI | `go install -v github.com/owasp-amass/amass/v4/...@master` | A | Alt | — | Heavier, does brute-force + more. |
| Threaded `dnspython` resolution | Python | bundled (`dnspython` in `pyproject.toml`) | A | Fallback | ✓ | Uses `reconnaissance/domain_dns/wordlists/subdomains-lite.txt`; calibrated against technique #9's wildcard baseline before counting hits. |

### 3. Permutation / altdns
| Tool | Type | Install | P/A | Role | Here | Notes |
|---|---|---|---|---|---|---|
| `altdns` | Python(CLI) | `pip install py-altdns` | A | Primary | — | Classic permutation tool. |
| `dnsgen` | Python(CLI) | `pip install dnsgen` | A | Alt | — | |
| `gotator` | CLI | `go install github.com/Josue87/gotator@latest` | A | Alt | — | |
| Python mutation generator | Python | bundled | A | Fallback | ✓ | Prefix/suffix injection (`dev-`, `-old`, `staging-`, …) on already-discovered names, resolved via `dnspython`. |

### 4. DNS record enum + SPF/DMARC/DKIM + DNSSEC
| Tool | Type | Install | P/A | Role | Here | Notes |
|---|---|---|---|---|---|---|
| `dig` | CLI | already installed | P | Primary | ✓ | `+short`/`+dnssec` flags cover records and DNSSEC in one tool. |
| `dnsx` | CLI | `go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest` | P | Alt | — | |
| `dnsrecon` | Python(CLI) | `pip install dnsrecon` | P | Alt | — | |
| `dnspython` query | Python | bundled | P | Fallback | ✓ | A/AAAA/MX/TXT/NS/SOA/CNAME + DS/RRSIG presence check; TXT records regex-parsed for SPF/DMARC/DKIM. |

### 5. Reverse DNS / PTR
| Tool | Type | Install | P/A | Role | Here | Notes |
|---|---|---|---|---|---|---|
| `dig -x` | CLI | already installed | P | Primary | ✓ | |
| `dnsx -ptr` | CLI | as above | P | Alt | — | |
| `dnspython` PTR query | Python | bundled | P | Fallback | ✓ | One query per discovered IP from technique #4. |

### 6. WHOIS
| Tool | Type | Install | P/A | Role | Here | Notes |
|---|---|---|---|---|---|---|
| RDAP via `requests` | API | none | P | Primary | ✓ (no install) | `https://rdap.org/domain/<domain>` bootstrap-redirects to the authoritative registry (Verisign, etc.); structured JSON, no scraping needed. |
| `whois` binary | CLI | `apt install whois` | P | Alt | — | |
| Hand-rolled RFC 3912 socket client | Python | bundled (stdlib `socket` only) | P | Fallback | ✓ | IANA-bootstrap: query `whois.iana.org` for the right TLD server, then query that server directly on TCP/43. No `python-whois` dependency needed — the protocol is simple enough to hand-roll. |

### 7. Zone transfer (AXFR)
| Tool | Type | Install | P/A | Role | Here | Notes |
|---|---|---|---|---|---|---|
| `dig axfr @ns` | CLI | already installed | A | Primary | ✓ | |
| `dnsrecon -a` | Python(CLI) | as above | A | Alt | — | |
| `dnspython` AXFR query | Python | bundled | A | Fallback | ✓ | Attempted against every NS found in #4; almost always refused by a properly configured server — that's expected, not an error. |

### 8. Subdomain takeover detection
| Tool | Type | Install | P/A | Role | Here | Notes |
|---|---|---|---|---|---|---|
| `subjack` | CLI | `go install github.com/haccer/subjack@latest` | A | Primary | — | Purpose-built, ships its own fingerprint DB. |
| `nuclei` (takeover templates) | CLI | already installed | A | Alt | ✓ (needs templates) | `nuclei -tags takeover`. |
| CNAME-chain + bundled fingerprint DB | Python | bundled (`dnspython`) | A | Fallback | ✓ | ~20 major providers (GitHub Pages, S3, Heroku, Azure, Netlify, Vercel, etc.) in `domain_dns/_patterns.py::TAKEOVER_SIGNATURES`, modeled on the public `can-i-take-over-xyz` reference list. |

### 9. Wildcard DNS detection
| Tool | Type | Install | P/A | Role | Here | Notes |
|---|---|---|---|---|---|---|
| `dnspython` resolve + compare | Python | bundled | A | Fallback (only option) | ✓ | Resolves a random UUID-prefixed subdomain; if it resolves, the zone has a wildcard — same calibration pattern as `web_application/content_bruteforce`'s soft-404 baseline. |

## 6. Certificates & Identity — full tool tables

One table per technique (matches `certificates_identity/README.md`'s numbering).

### 1. CT log mining (+ wildcard analysis)
| Tool | Type | Install | P/A | Role | Here | Notes |
|---|---|---|---|---|---|---|
| crt.sh JSON API | API | none — plain `requests.get()` | P | Primary | ✓ (no install) | `https://crt.sh/?q=%.<domain>&output=json`. Same 45s-timeout lesson from `domain_dns`: large/high-traffic domains can be slow on crt.sh's Postgres backend. |
| certspotter JSON API | API | none — plain `requests.get()` | P | Alt | ✓ (no install) | `https://api.certspotter.com/v1/issuances?domain=<domain>&include_subdomains=true&expand=dns_names`. Free tier is rate-limited but keyless. |

### 2. SAN/CN + chain/issuer inspection
| Tool | Type | Install | P/A | Role | Here | Notes |
|---|---|---|---|---|---|---|
| `openssl s_client` | CLI | already installed | P | Primary | ✓ | Fetches the live PEM; parsed the same way as the Python fallback (see below) — one parser, two ways of obtaining the cert bytes. |
| `sslscan` | CLI | `apt install sslscan` | P | Alt | — | |
| `testssl.sh` | CLI | `git clone https://github.com/drwetter/testssl.sh` | P | Alt | — | |
| Python `ssl` socket + `cryptography.x509` | Python | bundled (`cryptography` in `pyproject.toml`) | P | Fallback | ✓ | `ssl.getpeercert()` returns `{}` under `CERT_NONE` (required — we're not validating, just reading arbitrary certs) — only `getpeercert(binary_form=True)` works, so this is parsed via `cryptography.x509.load_der_x509_certificate`, not the stdlib's own (unusable here) parsed-dict form. Verified empirically against testfire.net before building. |

### 3. Weak-crypto detection
| Tool | Type | Install | P/A | Role | Here | Notes |
|---|---|---|---|---|---|---|
| `sslscan` | CLI | `apt install sslscan` | A | Alt (not wired) | — | Documented for a future pass — not implemented as a chooseable tool this build. |
| `testssl.sh` | CLI | clone + run | A | Alt (not wired) | — | Same — not implemented this build. |
| Python `ssl` protocol-restricted contexts + cert signature/key-size check | Python | bundled | A | Fallback (only implemented path) | ✓ | Reuses technique #2's already-parsed certificate for signature-algorithm (flags SHA-1/MD5) and RSA key-size (<2048 bits) checks — no new connection needed for those; only the protocol-downgrade attempts open new connections. Reports `protocol_downgrade_testable` per protocol rather than conflating "couldn't test" with "confirmed secure." `openssl s_client` per-protocol probing was considered as a Primary but not wired: it hits the identical OpenSSL-3.x security-level restriction as the Python path, so a CLI wrapper wouldn't add real capability here. |

### 4. Client-cert / mTLS detection
| Tool | Type | Install | P/A | Role | Here | Notes |
|---|---|---|---|---|---|---|
| Python `ssl` handshake-behavior probe | Python | bundled | A | Fallback (only option) | ✓ | Best-effort: attempts a normal handshake with no client cert; a server that *mandates* mTLS typically fails the handshake with a certificate-related alert, while "requested but optional" still succeeds — this technique can't always distinguish the two, and says so in its output rather than overclaiming. |

## 7. Network & Infrastructure — full tool tables

One table per technique (matches `network_infrastructure/README.md`'s numbering). Every
Python fallback here needs zero elevated privileges — see the "honest limitations" note
at the end of this section for the two techniques (`os_fingerprint`, `traceroute`) where
that constrains what the *fallback* can measure vs. what the *tool* can.

### 1. IP resolution + ASN lookup
| Tool | Type | Install | P/A | Role | Here | Notes |
|---|---|---|---|---|---|---|
| `asnmap` | CLI | `go install github.com/projectdiscovery/asnmap/cmd/asnmap@latest` | P | Primary | — | ProjectDiscovery's IP/domain → ASN/CIDR mapper. |
| `whois` (on IP) | CLI | `apt install whois` | P | Alt | — | Same binary `domain_dns/whois_lookup.py` uses, queried against an IP instead of a domain; parses `OriginAS:`/`origin:`/`OrgName:` lines. |
| Team Cymru IP-to-ASN DNS service | Python | bundled (`dnspython`, already a dependency) | P | Fallback | ✓ | Two TXT lookups (`<reversed-ip>.origin.asn.cymru.com` then `AS<n>.asn.cymru.com`) — no key, no install, the same "always available" bar every other fallback holds itself to. Verified against a live target during this build (resolved Rackspace's AS33070 for testfire.net). |

### 2. Port scanning (TCP)
| Tool | Type | Install | P/A | Role | Here | Notes |
|---|---|---|---|---|---|---|
| `nmap` (`-sT` connect scan) | CLI | already installed | A | Primary | ✓ | Plain TCP-connect scan — no raw-socket privileges needed, unlike `-sS`. |
| `naabu` | CLI | `go install github.com/projectdiscovery/naabu/v2/cmd/naabu@latest` | A | Alt | — | Fast, CONNECT mode works unprivileged; SYN mode needs raw sockets. |
| `masscan` | CLI | `apt install masscan` | A | Alt | — | Async SYN scanner — needs root/`cap_net_raw` to run at its real speed. |
| Threaded `socket.connect_ex` sweep | Python | bundled | A | Fallback | ✓ | Scans `_patterns.TOP_100_TCP_PORTS[:RECON_PORT_TOP_N]`; classifies open/closed/filtered from the connect_ex return code — the same signal a TCP-connect scan has always used, no privileges required. |

### 3. Port scanning (UDP)
| Tool | Type | Install | P/A | Role | Here | Notes |
|---|---|---|---|---|---|---|
| `nmap -sU` | CLI | already installed | A | Primary | ✓ | Ships per-service probe payloads for well-known ports — richer than the fallback's generic probe. |
| Connected-UDP socket probe | Python | bundled | A | Fallback | ✓ | `_patterns.COMMON_UDP_PORTS` only (a full sweep is far slower/noisier for UDP than TCP). Distinguishes `closed` (`ConnectionRefusedError`, delivered via ICMP port-unreachable on a *connected* UDP socket — no raw socket needed on Linux) from the inherent `open\|filtered` ambiguity every UDP scanner reports on timeout. |

### 4. Service/version fingerprint
| Tool | Type | Install | P/A | Role | Here | Notes |
|---|---|---|---|---|---|---|
| `nmap -sV` | CLI | already installed | A | Primary | ✓ | Its probe-and-signature-match database is far richer than anything worth hand-rolling. |
| Banner grab + regex (Python) | Python | bundled | A | Fallback | ✓ | Raw banner read for banner-announcing services (SSH/FTP/SMTP/...); raw HTTP `HEAD` for `_patterns.WEB_PORTS`; matched against `SERVICE_BANNER_PATTERNS`. Only runs against ports `port_scan_tcp` already found open. |

### 5. OS fingerprinting
| Tool | Type | Install | P/A | Role | Here | Notes |
|---|---|---|---|---|---|---|
| `nmap -O` | CLI | already installed | A | Primary | ✓ (needs raw-socket privileges to actually run — falls through to the fallback otherwise) | Real TCP/IP stack fingerprinting; the authoritative option when privileges allow it. |
| `ping` TTL heuristic | Python | bundled (shells out to the system `ping` binary, present on essentially every Linux box) | A | Fallback | ✓ | Buckets the reply's TTL against `_patterns.TTL_OS_SIGNATURES` (≈64→Linux/Unix, ≈128→Windows, ≈255→network gear/Solaris). The *caller* needs no special privilege — `ping` itself already has `cap_net_raw`/setuid. Always reported with `os_confidence: "heuristic"`, never claimed as authoritative. |

### 6. Traceroute / topology
| Tool | Type | Install | P/A | Role | Here | Notes |
|---|---|---|---|---|---|---|
| `traceroute` | CLI | `apt install traceroute` | A | Primary | — | Ships with raw-socket capability already (setuid/`cap_net_raw`) — no special handling needed by the caller. |
| `mtr` (`-r` report mode) | CLI | `apt install mtr-tiny` | A | Alt | ✓ | Same privilege story as `traceroute`. Confirmed as the tool actually selected during this build's live-target test (system `traceroute` binary wasn't present). |
| Unprivileged ICMP `SOCK_DGRAM` traceroute | Python | bundled | A | Fallback | ✓ (**environment-dependent**, see note below) | Uses Linux's unprivileged "ping socket" (`net.ipv4.ping_group_range`). When the running user/group isn't covered by that sysctl (common in containers/sandboxes), socket creation raises `PermissionError` — reported as `testable: false` with the reason, never a silently-empty hop list. |

### 7. CDN / WAF / LB detection
| Tool | Type | Install | P/A | Role | Here | Notes |
|---|---|---|---|---|---|---|
| `cdncheck` | CLI | `go install github.com/projectdiscovery/cdncheck/cmd/cdncheck@latest` | P | Primary | — | IP-range-based CDN+WAF+cloud classification in one tool — also used by technique 8. |
| `wafw00f` | CLI | already installed | A | Alt | ✓ | Same tool `web_application/waf_detect.py` (technique 16 there) already uses — HTTP-layer WAF fingerprinting. |
| ASN/org-string match (Python) | Python | bundled | P | Fallback | ✓ | Matches `asn_lookup`'s already-fetched ASN number/org string against `_patterns.CDN_ASN_SIGNATURES`/`CDN_ORG_NAME_MARKERS` — zero new requests, which is why this technique is tagged `PASSIVE=True` overall. |
| One optional HTTP `HEAD` + header check (Python) | Python | bundled (`requests`) | A | Fallback (gated) | ✓ | The one genuinely *additional* request this technique can make — checks `_patterns.CDN_HEADER_MARKERS` (`cf-ray`, `x-amz-cf-id`, ...). Skipped entirely under `--only-passive`. |

### 8. Cloud-provider fingerprint
| Tool | Type | Install | P/A | Role | Here | Notes |
|---|---|---|---|---|---|---|
| `cdncheck` (`-cloud`) | CLI | as technique 7 | P | Primary | — | |
| ASN org-string regex match (Python) | Python | bundled | P | Fallback (only implemented path) | ✓ | `_patterns.CLOUD_ORG_PATTERNS` against `asn_lookup`'s org string (AWS/Azure/GCP/DigitalOcean/...). Zero new requests — unconditionally passive, no gating needed. Records the well-known metadata endpoint (169.254.169.254 variants) as a *reference*, never queries it — that's the payoff data for a later SSRF finding, see [cloud_thirdparty/](cloud_thirdparty/README.md). |

### 9. Firewall / IDS detection
| Tool | Type | Install | P/A | Role | Here | Notes |
|---|---|---|---|---|---|---|
| `nmap -sA` (ACK scan) | CLI | already installed | A | Primary | ✓ (needs raw-socket privileges to actually distinguish unfiltered/filtered — falls through otherwise) | The real ACK-scan filtering signal. |
| Connect-scan summary (Python) | Python | bundled | A | Fallback (only implemented path) | ✓ | Needs no new probes at all — `port_scan_tcp`'s plain TCP-connect scan already distinguishes `closed` (RST) from `filtered` (silent timeout) per port, which is exactly the signal firewall detection needs. Pure summary of already-collected data. |

### 10. SSL/TLS inspection
| Tool | Type | Install | P/A | Role | Here | Notes |
|---|---|---|---|---|---|---|
| *(delegates)* | — | — | P/A | — | ✓ | **Not reimplemented here.** Calls [certificates_identity/](certificates_identity/README.md)'s `run_cert_recon()` directly (technique 2/3/4 above) and folds the result into this domain's `tls_summary`/`findings` — see the ownership note both READMEs state. |

### 11. Shodan/Censys/ZoomEye
| Tool | Type | Install | P/A | Role | Here | Notes |
|---|---|---|---|---|---|---|
| Shodan REST API | API | no install — obtain a key at shodan.io, set `RECON_SHODAN_API_KEY` | P | Primary | — (needs a key) | Called directly via `requests.get("https://api.shodan.io/shodan/host/<ip>", params={"key": ...})` — no `shodan` SDK dependency. |
| Censys REST API v2 | API | no install — obtain credentials at censys.io, set `RECON_CENSYS_API_ID` + `RECON_CENSYS_API_SECRET` | P | Alt | — (needs credentials) | `requests.get(..., auth=(id, secret))` — no `censys` SDK dependency. |
| *(no fallback)* | — | — | — | — | — | Skipped gracefully (not an error) when no key/credentials are configured — same convention `RECON_SECURITYTRAILS_API_KEY` established for `domain_dns`. No ZoomEye implementation this pass: it has no free/keyless tier worth building against, and Shodan+Censys already cover the "internet-wide scan database" purpose. |

**Honest limitations (by design, not bugs):** `os_fingerprint`'s Python fallback is a
TTL heuristic, never authoritative (`os_confidence` always says so explicitly).
`traceroute`'s Python fallback depends on `net.ipv4.ping_group_range` being configured
for the running user — when it isn't, the technique reports `testable: false` with the
reason rather than an empty/misleading hop list. `port_scan_udp` results legitimately
include `open|filtered` — that ambiguity is inherent to UDP scanning, not a parsing gap.
All three mirror the honesty convention `certificates_identity/tls_weakness.py`
established with `protocol_downgrade_testable`.

## 8. Cloud & Third-party — full tool tables

One table per technique (matches `cloud_thirdparty/README.md`'s numbering). `boto3` is
already a hard dependency (used directly for AWS bucket testing, not routed through
`ToolRegistry` — same treatment `cryptography`/`dnspython` get elsewhere) — no new
install needed for the AWS path. Azure/GCS checks use plain `requests` against public
REST/anonymous-listing endpoints; no `azure-storage-blob`/`google-cloud-storage` SDK
exists in this repo and none is needed.

### 1. Bucket enumeration
| Tool | Type | Install | P/A | Role | Here | Notes |
|---|---|---|---|---|---|---|
| `s3scanner` | CLI | `pip install s3scanner` | A | Primary | — | Bucket enumeration + permission testing in one tool. |
| `cloud_enum` | CLI | `pipx install cloud-enum` | A | Alt | — | Multi-provider (S3/Azure/GCS) permutation scanner. |
| Permutation + DNS existence check (Python) | Python | bundled (`dnspython`, already a dependency) | P | Fallback | ✓ | **Provider-specific, confirmed empirically during this build**: `*.s3.amazonaws.com`/`*.storage.googleapis.com` are wildcard-DNS-routed (any name resolves regardless of bucket existence — existence is validated at the HTTP layer via the Host header, not DNS), so only Azure Blob (`*.blob.core.windows.net`, which DOES allocate DNS per-account) gets a real DNS existence check here; S3/GCS candidates are emitted unconfirmed for technique 2 to resolve existence+access together in one active round-trip. |

### 2. Bucket permission testing
| Tool | Type | Install | P/A | Role | Here | Notes |
|---|---|---|---|---|---|---|
| `s3scanner` | CLI | as above | A | Alt | — | |
| `boto3` unsigned client (AWS) / raw `requests` (Azure/GCS) | Python | bundled (`boto3` already a hard dependency) | A | Fallback (only implemented path) | ✓ | `Config(signature_version=UNSIGNED)` for anonymous S3 `list_objects_v2`; Azure via `?comp=list` container-listing probe; GCS via the public `storage/v1/b/<name>/o` JSON API. Classifies `private/listable/public`. **Scope-gated**: a `'reference'`-sourced bucket (literally linked by the target) is tested by default; a `'permutation'`-guessed one is skipped unless its exact host is in `RECON_SCOPE_ALLOW` — verified live during this build (46 permutation candidates found, only the one explicitly scope-allowed bucket was actually checked). Write-testing (`RECON_CLOUD_ALLOW_WRITE_TEST`, off by default) is AWS/Azure only — anonymous GCS writes aren't achievable via plain REST. |

### 3. Cloud metadata reachability
| Tool | Type | Install | P/A | Role | Here | Notes |
|---|---|---|---|---|---|---|
| Static lookup table (Python) | Python | bundled | P | Fallback (only option) | ✓ | Zero new requests — never queries `169.254.169.254`, only records the reference for the agentic stage's SSRF correlation. Only fires on a **confirmed** bucket (technique 1's Azure DNS hit or technique 2's real access classification) — an unconfirmed S3/GCS permutation guess exists for every provider on every target and must not be treated as evidence of real usage (a bug caught and fixed during this build's own testing). |

### 4. SaaS misconfiguration
| Tool | Type | Install | P/A | Role | Here | Notes |
|---|---|---|---|---|---|---|
| `nuclei` (`-tags jira,confluence,jenkins,gitlab,exposure`) | CLI | already installed | A | Primary | ✓ (needs templates) | A live scan against a single host commonly takes 30-60s+ without templates cached — capped at 60s here so it never blocks the rest of the run. |
| DNS-probe + gated HTTP-confirm + signature match (Python) | Python | bundled | P/A | Fallback | ✓ | `_patterns.SAAS_SUBDOMAIN_LABELS` resolved via DNS (passive); for labels that resolve, an HTTP GET (skipped under `--only-passive`) is matched against `_patterns.SAAS_SIGNATURE_MARKERS` to confirm product. |

### 5. CI/CD & dev/staging exposure
| Tool | Type | Install | P/A | Role | Here | Notes |
|---|---|---|---|---|---|---|
| `nuclei` (`-tags exposure,devops`) | CLI | already installed | A | Primary | ✓ (needs templates) | Same 60s cap as technique 4. |
| DNS-probe + gated HTTP-confirm (Python) | Python | bundled | P/A | Fallback | ✓ | Shares `ctx.probe_subdomain_candidates()` with technique 4 (shared plumbing, not a merged technique) against `_patterns.DEVSTAGE_SUBDOMAIN_LABELS`. No product to fingerprint — "confirmed" just means resolved AND HTTP-reachable. |

### 6. Leaked cloud keys/tokens
| Tool | Type | Install | P/A | Role | Here | Notes |
|---|---|---|---|---|---|---|
| `gitleaks` / `trufflehog` | CLI | already registered (content_discovery build) | P | Alt (documented, not wired) | — | Both scan a LOCAL clone/filesystem, not a remote URL — not auto-invokable against a live target in this pipeline, same "documented, not wired" precedent `certificates_identity/cert_inspect.py` sets for `sslscan`/`testssl`. |
| Homepage + same-origin JS fetch + regex (Python) | Python | bundled | P | Fallback (only implemented path) | ✓ | Reuses `attack_surface/_patterns.SECRET_PATTERNS` (not re-authored) plus this domain's own `_patterns.CLOUD_KEY_PATTERNS` (AWS/GCP/Azure-specific shapes). Different "where" than content_discovery's code_dorking/paste_monitor: this looks at what the target itself currently serves, not third-party repos/pastes. |

## 9. Bundled / no-install baseline

Everything marked `Fallback ✓` above ships in this repo and needs no external install:
- **Wordlist**: `reconnaissance/web_application/wordlists/common-lite.txt` — a compact
  (~1–2k entries) path list covering the highest-hit-rate admin/backup/config/API paths, so
  brute-force (#5), vhost (#11), and CMS probing work immediately. Override with
  `RECON_WORDLIST_DIR` to point at a full SecLists checkout when available.
- **Patterns**: `web_application/_patterns.py` (extends `attack_surface/_patterns.py`'s
  `TECH_PATTERNS`, `SECRET_PATTERNS`, `AUTH_PATTERNS`, `SENSITIVE_FILE_PATTERNS`) for
  tech/secret/CMS/error/WAF signature matching without any external tool.
  `network_infrastructure/_patterns.py` similarly bundles its own top-ports lists,
  banner regexes, TTL/CDN/cloud signature tables — no wordlist file needed for this
  domain, its "wordlists" are small enough to be plain Python constants.
- **HTTP engine**: `requests` (sync) + `httpx` library (async) + `playwright`/`patchright`
  (JS-rendered pages, screenshots) — all already in `pyproject.toml`.

## 10. Install matrix (optional upgrades)

Installing any of these strengthens the corresponding technique automatically — no code
changes needed, `ToolRegistry` detects them on the next run.

```bash
# Go-based tools (ProjectDiscovery + others) → ~/go/bin
go install github.com/projectdiscovery/httpx/cmd/httpx@latest        # then: export HTTPX_PD_BIN=$HOME/go/bin/httpx
go install github.com/projectdiscovery/katana/cmd/katana@latest
go install github.com/OJ/gobuster/v3@latest
go install github.com/sensepost/gowitness@latest
go install github.com/hakluke/hakrawler@latest
go install github.com/tomnomnom/httprobe@latest
go install github.com/d3mondev/puredns/v2@latest       # domain_dns: subdomain brute-force
go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest
go install github.com/haccer/subjack@latest             # domain_dns: takeover
go install github.com/Josue87/gotator@latest             # domain_dns: permutation
go install -v github.com/owasp-amass/amass/v4/...@master # domain_dns: subdomain enum (passive+active)
go install github.com/projectdiscovery/asnmap/cmd/asnmap@latest    # network_infrastructure: ASN lookup
go install github.com/projectdiscovery/naabu/v2/cmd/naabu@latest   # network_infrastructure: TCP port scan (alt)
go install github.com/projectdiscovery/cdncheck/cmd/cdncheck@latest # network_infrastructure: CDN/WAF/cloud detection

# Rust
cargo install feroxbuster
cargo install x8

# Python (pipx recommended)
pipx install arjun
pipx install dirsearch
pip install graphw00f clairvoyance trufflehog
pip install py-altdns dnsgen dnsrecon               # domain_dns: permutation + DNS record enum
pip install s3scanner                                # content_discovery + cloud_thirdparty: bucket enumeration/perms
pipx install cloud-enum                              # content_discovery + cloud_thirdparty: multi-provider bucket enum (alt)
go install github.com/tomnomnom/waybackurls@latest    # content_discovery: wayback (alt to gau)
go install github.com/gitleaks/gitleaks/v8@latest      # content_discovery + cloud_thirdparty: local-clone secret scan (documented Alt, not wired)
pip install git-dumper                                  # content_discovery: exposed .git detection (Alt — detection tool itself does NOT dump)

# System packages
sudo apt install whatweb          # Ruby-based
sudo apt install whois            # domain_dns: WHOIS (RDAP via requests is the primary, no-install path)
sudo apt install sslscan          # certificates_identity: weak-crypto detection
sudo apt install masscan          # network_infrastructure: TCP port scan (alt, needs root/cap_net_raw)
sudo apt install traceroute mtr-tiny  # network_infrastructure: traceroute/topology
sudo apt install libimage-exiftool-perl  # content_discovery: doc_metadata (richer than the pure-Python fallback)
gem install wpscan

# boto3 is already a hard dependency (pyproject.toml) — no install needed for
# cloud_thirdparty's AWS bucket-permission testing (bucket_perms.py uses it directly,
# not through ToolRegistry, same as cryptography/dnspython elsewhere).

# Shodan / Censys (network_infrastructure: exposure_search — no SDK, just an API key)
export RECON_SHODAN_API_KEY=...            # https://account.shodan.io/
export RECON_CENSYS_API_ID=...             # https://search.censys.io/account/api
export RECON_CENSYS_API_SECRET=...

# GitHub (content_discovery: code_dorking — no SDK, just a token)
export RECON_GITHUB_TOKEN=...              # https://github.com/settings/tokens (public_repo scope)

# testssl.sh (certificates_identity — no package manager install, clone + run the script)
git clone https://github.com/drwetter/testssl.sh ~/testssl.sh

# nuclei templates (nuclei itself is already installed)
nuclei -update-templates

# Wordlists
git clone https://github.com/danielmiessler/SecLists ~/SecLists
export RECON_WORDLIST_DIR=~/SecLists/Discovery/Web-Content   # or Discovery/DNS for domain_dns
```

## 11. Other recon domains — tool tables (scaffold, TODO)

These sections are placeholders for when each domain gets its own implementation pass.
Follow the same table format as §4/§5/§6/§7/§8 (Primary / Alt / Fallback, Type, P/A,
Install, Here). Domain & DNS, Certificates & Identity, Network & Infrastructure, and
Cloud & Third-party are now fully populated — see §5/§6/§7/§8 above.

### Content Discovery
_Code is scaffolded (`reconnaissance/content_discovery/` — full package/orchestrator/
context/models structure, technique contracts defined) but technique bodies are still
`TODO(impl)` pending a follow-up pass. Tool references already registered in
`tools/catalog.py`: `gau` (✓ installed, Primary for wayback), `waybackurls`, `github_api`
(key-gated), `gitleaks`/`trufflehog` (documented, not wired), `exiftool`/`metagoofil`,
`s3scanner`/`cloud_enum`, `git_dumper`. Populate this section's full tables once the
technique bodies land._

### Email & People OSINT
_TODO — populate when `reconnaissance/email_people_osint/` is implemented. Expected
primaries: `theHarvester`, HaveIBeenPwned API, `linkedin2username`._

### Aggregation & Correlation
_TODO — populate when `reconnaissance/aggregation_correlation/` is implemented. Likely
pure-Python (no external tools) — merge/dedup/scope/score logic only._

## Related

- [web_application/README.md](web_application/README.md),
  [domain_dns/README.md](domain_dns/README.md),
  [certificates_identity/README.md](certificates_identity/README.md),
  [network_infrastructure/README.md](network_infrastructure/README.md), and
  [cloud_thirdparty/README.md](cloud_thirdparty/README.md) — the five domains with a
  fully implemented, running system as of this build (`content_discovery/` is
  scaffolded — package/orchestrator structure in place, technique bodies pending).
- `reconnaissance/tools/catalog.py` — the machine-readable twin of this file (implemented
  alongside the code system). `ToolSpec`'s `env_keys` field and `ToolRegistry`'s
  `type == "api"` handling were added for `network_infrastructure`'s Shodan/Censys
  entries — the first tools in the catalog with no binary at all.
- `reconnaissance/_orchestrator_base.py` — the dependency-layering/technique-loading
  logic shared by every domain's `orchestrator.py`, extracted once `domain_dns` needed
  the same pattern `web_application` already used.
