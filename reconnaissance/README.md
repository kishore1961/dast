# reconnaissance/

> Design rationale & the plan this module was built from: **[plan.md](plan.md)**. This
> README covers *what exists and how to run it*; `plan.md` covers *why it's built this way*.

The **reconnaissance module** for this DAST/VAPT system. Reconnaissance ("recon") is the
first thing a professional pentester does on any engagement: before you attack anything,
you build a complete map of what the target actually *is* — every domain, subdomain, IP,
open port, live host, hidden endpoint, exposed cloud bucket, leaked credential, and
harvested email that belongs to it.

> **Status: partially implemented.** This started documentation-first. **Six of the eight
> domains are now built and verified** — **Domain & DNS**, **Certificates & Identity**,
> **Web Application**, **Network & Infrastructure**, **Cloud & Third-party**, and
> **Content & Data Discovery** — and the repo-root
> **[`recon.py`](#running-the-implemented-domains-today-reconpy)** runs all six against
> one target in a single command (see §5). The remaining two domains — **Email & People
> (OSINT)** and **Aggregation & Correlation** — stay documentation-first: each of those
> sub-READMEs still ends with a **Planned module layout** section describing the code a
> later pass will add, so the architecture is fixed even though those collectors aren't
> written.

---

## 1. What reconnaissance is, and why it comes first

The rest of this repo's pipeline (`main.py` → `attack_surface/` extraction →
`zap.ZAPScanner` → LLM analysis → agentic exploitation in `main_attack.py`) starts from a
**single, already-known** `TARGET_URL` in `.env`. That is the equivalent of a pentester
being handed one URL and attacking only that page.

Real engagements don't work that way. Findings almost always live in the assets *you
didn't know existed*:

- the forgotten `staging.` or `dev.` subdomain running an old, unpatched app,
- the dangling `CNAME` pointing at an unclaimed cloud resource (subdomain takeover),
- the public S3 bucket, the exposed `.git` directory, the `.env` committed to a public repo,
- the admin panel on a non-obvious path, the internal API documented in a JS bundle.

**Reconnaissance is the process of discovering all of that** so nothing on the real attack
surface goes untested. A scanner that only ever looks at the one URL you hand it is
guaranteed to have blind spots — recon removes them.

Its purpose in security testing, in one line: **turn "here is one URL" into "here is the
target's entire attack surface," so every later attack step is aimed at something real.**

---

## 2. Passive vs Active recon (and why the distinction matters)

Every technique in the sub-READMEs is tagged **Passive** or **Active**. The difference is
not academic — it drives *risk*, *stealth*, and *what you're legally allowed to do*.

| | **Passive recon** | **Active recon** |
|---|---|---|
| **Definition** | You never send a packet to the target. You read data *about* the target from third parties. | You directly probe the target's own infrastructure. |
| **Examples** | Certificate Transparency logs, WHOIS, passive DNS, search-engine dorking, breach databases, Shodan | Port scanning, DNS brute-forcing, directory brute-forcing, banner grabbing, zone-transfer attempts |
| **Footprint on target** | None — invisible to the target | Visible in the target's logs/IDS; can trip rate limits or WAFs |
| **Authorization** | Usually always in-scope; but OSINT on *people* still has privacy/legal limits | Requires **explicit written authorization** for the specific hosts/ranges |
| **When to use** | Always start here — it's free intelligence with zero risk | Only after scope is confirmed, to fill gaps passive recon can't reach |

**Rule of thumb:** exhaust passive sources first (they're stealthy and low-risk), then use
active techniques deliberately, only against confirmed in-scope assets.

---

## 3. Where recon sits in a VAPT engagement (phase model)

This module follows the standard PTES/kill-chain ordering. Recon is phases 2–4 below;
everything the rest of this repo already does is phase 5+.

```
  1. SCOPE            Define what is in/out of scope (domains, IP ranges, rules of engagement)
        │
  2. PASSIVE RECON    OSINT only — CT logs, WHOIS, DNS aggregators, dorking, breach data
        │
  3. ACTIVE RECON     Probe confirmed assets — port scan, service/tech fingerprint, brute-force
        │
  4. AGGREGATION      Merge everything into one asset inventory; validate scope; prioritize
        │
  ─────────────────── hand-off ───────────────────
        │
  5. SCANNING         (existing) attack_surface/ extraction + zap.ZAPScanner per host
  6. EXPLOITATION     (existing) agentic per-surface tool testing (main_attack.py)
  7. REPORTING        (existing) report_html.py / streamlit dashboard
```

---

## 4. The recon domains (one README each)

Web and web-application targets only — **mobile app binary analysis is out of scope.**

| Domain | Purpose in one line | README | Status |
|---|---|---|---|
| **Domain & DNS** | Find every domain/subdomain and DNS fact about the target | [domain_dns/](domain_dns/README.md) | ✅ built |
| **Network & Infrastructure** | Find which hosts/ports/services are actually listening | [network_infrastructure/](network_infrastructure/README.md) | ✅ built |
| **Web Application** | Discover the hosts, paths, params, and tech stack of the web layer | [web_application/](web_application/README.md) | ✅ built |
| **Content & Data Discovery** | Find what the target leaks about itself elsewhere (dorks, repos, archives) | [content_discovery/](content_discovery/README.md) | ✅ built |
| **Email & People (OSINT)** | Harvest emails, employees, and breach exposure for the human attack surface | [email_people_osint/](email_people_osint/README.md) | planned |
| **Certificates & Identity** | Mine TLS certificates as a data source (subdomains, weak crypto, mTLS) | [certificates_identity/](certificates_identity/README.md) | ✅ built |
| **Cloud & Third-party** | Find exposed buckets, SaaS, CI/CD, and leaked keys | [cloud_thirdparty/](cloud_thirdparty/README.md) | ✅ built |
| **Aggregation & Correlation** | Merge all of the above into one scored asset inventory | [aggregation_correlation/](aggregation_correlation/README.md) | planned |

Suggested reading order matches the phase model: Domain & DNS → Certificates → Network →
Web Application → Content Discovery → Cloud → Email/People → Aggregation.

---

## 5. How this plugs into THIS repo (the integration hook)

Recon is the **target-expansion / "STEP −1" layer** that runs *before* the existing
pipeline. Its job is to turn one `TARGET_URL` into an **asset inventory** — many hosts,
URLs, and parameters — which then feed the pipeline that already exists.

```
  TARGET_URL (one URL)
        │
        ▼
  reconnaissance/  ──►  Output/<hostname>/recon/asset_inventory.json
        │                    { assets:[{host, ips, ports, tech, urls}], emails, leaks, ... }
        │
        ▼   (for each discovered in-scope host)
  attack_surface.extract_all_attack_surfaces(host)   ── attack_surface/orchestration.py:162
        │
        ▼
  zap.zap_scanner.ZAPScanner(host).run()
        │
        ▼
  main_attack.py  (agentic per-surface tool testing)
```

- The **asset inventory schema** is defined in
  [aggregation_correlation/](aggregation_correlation/README.md) — it is the canonical
  output every recon domain contributes to.
- Recon output follows the existing `Output/<hostname>/` convention (see `main.py:29-41`),
  writing under **`Output/<hostname>/recon/`** — alongside the `attack_surface/`,
  `attack_surfaces/`, and `modified/` folders the pipeline already produces.

> **This wiring is documented, not implemented, in this pass.** No change is made to
> `main.py` or `run_e2e.py`. A later pass iterates `asset_inventory.json`'s `assets[]` and
> feeds each host into `extract_all_attack_surfaces()` / `ZAPScanner`.

### Running the implemented domains today: `recon.py`

The repo-root **`recon.py`** is the single entry point that runs every *built* domain
against one target — matching the existing `main.py` / `run_e2e.py` / `report_html.py`
convention of root-level orchestration scripts.

```bash
python recon.py                                          # reads TARGET_URL from .env
python recon.py --target testfire.net                    # bare domain OR full URL, either works
python recon.py --only-passive                           # narrows all six domains at once
python recon.py --skip domain_dns,certificates_identity  # run a subset
```

It runs the six built domains **in phase-model order** (§3) — `domain_dns` →
`certificates_identity` → `web_application` → `network_infrastructure` →
`cloud_thirdparty` → `content_discovery` — against the *same single target*.
`network_infrastructure` runs
before `cloud_thirdparty` (and after `certificates_identity`) since its TLS-inspection
technique delegates back into `certificates_identity`'s own orchestrator (see
[network_infrastructure/README.md](network_infrastructure/README.md)'s ownership note) —
running it after `certificates_identity` keeps the phase-model reading order intuitive,
though the two calls are independent (`network_infrastructure` invokes `run_cert_recon`
itself, it doesn't reuse step 2's result). Each domain's run is isolated: one domain
failing entirely (e.g. no network) never prevents the others, the same "one technique's
failure never aborts the run" philosophy each orchestrator already uses internally.

**Scope, stated honestly:**

- It runs all six domains against the **one** given target. It does **not** yet fan
  `web_application`/`network_infrastructure`/`cloud_thirdparty`/`content_discovery` out
  across every subdomain `domain_dns` discovers — that cross-domain
  target-expansion is the integration described above, still *documented, not wired*
  (wikipedia.org alone turned up 753 subdomains in testing, so blind fan-out would make
  runtime unpredictable). `recon.py` keeps that status quo; it doesn't change it.
- It writes **`Output/<hostname>/recon/summary.json`** — a lightweight, this-run-only
  cross-domain summary (per-domain technique counts, all findings merged and sorted by
  severity, discovered subdomain/hostname lists). This is deliberately **not** the full
  `asset_inventory.json` schema defined in
  [aggregation_correlation/](aggregation_correlation/README.md) (scope validation,
  `assets[].risk_score`, `leaks`, `cloud_assets`, change detection). That remains a
  separate, not-yet-built domain; a partial imitation of its schema here would be worse
  than clearly not claiming to be it.

---

## 6. Planned future code layout

When implemented, this module will mirror the proven structure of the existing
`attack_surface/` package (see `attack_surface/README.md`), so it fits the codebase's
conventions and reuses its patterns:

```
reconnaissance/
├── _config.py         # env-driven config + Output/<host>/recon/ dir setup   (mirrors attack_surface/_config.py)
├── _storage.py        # per-domain JSON dumps + asset_inventory.json          (mirrors attack_surface/_storage.py)
├── _helpers.py        # scope checks, host/URL normalization, dedup           (mirrors attack_surface/_helpers.py)
├── _patterns.py       # regexes: secrets, emails, tech fingerprints, takeover signatures
├── orchestration.py   # run_recon(target, categories) entry point + phase sequencing
├── cli.py             # standalone CLI (python -m reconnaissance ...)
├── models.py          # dataclasses: Asset, Host, SubdomainRecord, EmailRecord, Leak, ...
└── <domain>/          # one package per recon domain, technique modules inside
```

**Reuse, don't reinvent:** `scan/layout.py` already provides `slugify`,
`write_json_atomic`, `build_run_id`, `target_folder_from_url`, and `utc_now_iso` — the
recon storage layer should use these rather than writing its own. Add `reconnaissance*` to
`pyproject.toml`'s `[tool.setuptools.packages.find] include` list only once code lands.

---

## 7. Scope, authorization & legal notice

⚠️ **This is a security-testing module. Only run reconnaissance against systems you are
explicitly authorized to test.**

- **Active** techniques (port scanning, brute-forcing, zone transfers, banner grabbing)
  touch the target directly and must be covered by written authorization (a signed
  engagement, a bug-bounty program's scope, or your own infrastructure).
- **Passive** techniques are stealthy but **not consequence-free**: OSINT that targets
  *people* (email harvesting, employee enumeration, breach lookups) is bound by privacy
  law and program rules even though "you're only reading." See
  [email_people_osint/](email_people_osint/README.md) for the specific cautions.
- Always honor the engagement's **rules of engagement** and the out-of-scope list. Scope
  validation is a first-class recon step — see
  [aggregation_correlation/](aggregation_correlation/README.md).
