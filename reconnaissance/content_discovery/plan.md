# Build `reconnaissance/content_discovery/` (full implementation)

## Context

`content_discovery` is the OSINT-sweep domain: it finds **what the target has already
leaked in places it doesn't control** — search-engine indexes, public code repos, paste
sites, web archives, published-document metadata, cloud-bucket references, and exposed
`.git`/`.env` artifacts on the target itself. Built after the other five domains, on the
identical architecture (uniform `NAME`/`PASSIVE`/`DEPENDS_ON`/`TOOLS`/`run(ctx)->dict`
technique contract, the shared `_orchestrator_base`, the `Output/<host>/recon/<domain>/`
output convention, `request_count` HTTP telemetry). It is wired into repo-root `recon.py`
as **STEP 6**.

**Honest-core design philosophy (the defining constraint of this domain).** Unlike DNS or
certs, most of this domain's *ideal* sources have no free, reliable, keyless API — Google/
Bing have no free programmatic search, Pastebin's scraping API is paid, GitHub code search
is token-gated. Rather than pretend otherwise, every technique is built so its **guaranteed
deliverable is real and keyless**, with richer results layered on *when* a tool/key is
present:

- `search_dorking`'s guaranteed output is the **ready-to-run dork query set** (an analyst
  can paste it into any engine); a best-effort DuckDuckGo-HTML scrape adds result URLs when
  not rate-limited. Never claims to be an exhaustive index.
- `code_dorking` **skips gracefully** (not an error) with no `RECON_GITHUB_TOKEN` — the same
  keyless-source-absent convention `network_infrastructure/exposure_search` set for Shodan/
  Censys.
- `paste_monitor` reports `reliable` **separately** from `paste_urls`, so a genuinely empty
  result and a blocked/rate-limited search look different in the data, not both "found
  nothing."
- `wayback` is the **anchor technique** — the one strong, reliable, high-yield, keyless
  source (`gau` → `waybackurls` → the Wayback CDX API fallback). Everything downstream
  (`doc_metadata`, `bucket_discovery`) reads the URL set it produces.

**No new required Python dependencies.** The pure-Python fallbacks reuse what's already
installed: `requests` (HTTP), stdlib `zipfile`/`xml`/`re` (OOXML + PDF metadata), and
`Pillow` (already a dep — image EXIF). No PDF/Office library is added; legacy binary
`.doc`/`.xls`/`.ppt` are left to `exiftool` when present (OLE parsers aren't worth
hand-rolling).

## Techniques (7, matches the README table 1:1) + layers

| # | key | P/A | DEPENDS_ON | Primary → Alt → Python fallback |
|---|---|---|---|---|
| 1 | `search_dorking` | P | — | `googler --json` → — → substitute domain into `_patterns.DORK_TEMPLATES` (guaranteed) + best-effort DuckDuckGo-HTML scrape |
| 2 | `code_dorking` | P | — | GitHub code-search API (token-gated; skips gracefully) → `gitleaks`/`trufflehog` (documented Alts — local-clone scanners, not remote search, so not auto-wired) → n/a. Matches `attack_surface._patterns.SECRET_PATTERNS` (reused, not re-authored) against `text_matches` fragments; evidence **redacted**, never the full secret |
| 3 | `paste_monitor` | P | — | — → — → reuses `search_dorking`'s DDG machinery scoped to `site:pastebin.com <domain>`, fetches each hit's `/raw/` endpoint, reuses `code_dorking.scan_snippet_for_secrets` |
| 4 | `wayback` | P | — | `gau --subs` → `waybackurls` → Wayback **CDX API** (`*.<domain>/*`, `collapse=urlkey`, capped by `RECON_WAYBACK_LIMIT`) — the always-available high-yield fallback |
| 5 | `doc_metadata` | **A** | `search_dorking`, `wayback` | `exiftool -json` → `metagoofil` → pure-Python: PDF `/Info` regex, OOXML `docProps` via `zipfile`+`xml`, image EXIF via Pillow. Runs only against doc-flavored URLs upstream surfaced (`_patterns.DOC_EXTENSIONS`), capped at `MAX_DOCS=25` |
| 6 | `bucket_discovery` | P | `wayback`, `search_dorking` | Two halves: **passive** ref-extraction (`_patterns.BUCKET_REF_PATTERNS` over the upstream URL set) + name permutation; **active** (gated on `ctx.only_passive`) light listing GET to classify access |
| 7 | `exposed_vcs` | **A** | — | fetch `_patterns.EXPOSED_VCS_PATHS` against the target root and **content-validate** each hit before flagging → `git_dumper` (documented Alt; dumping is exploitation, not recon) |

`topological_layers()` resolves to **2 layers**: layer 1 is everything without a dependency
(`search_dorking`, `code_dorking`, `paste_monitor`, `wayback`, `exposed_vcs`); layer 2 is
`doc_metadata` + `bucket_discovery`, which both read the discovered-URL set the first layer
fills.

## Key design decisions (and why)

- **Reuse the repo's canonical secret regexes, don't re-author.** `code_dorking` and
  `paste_monitor` both scan with `attack_surface._patterns.SECRET_PATTERNS` — the same set
  `web_application/js_recon.py` already uses. One source of truth for "what a secret looks
  like." Evidence is always **redacted** (`abc123…redacted…wxyz`), never the raw match.
- **Intra-domain reuse is fine; cross-domain code coupling is not.** `paste_monitor` imports
  `search_dorking`'s DDG helpers and `code_dorking`'s scanner — same package, shared
  plumbing. It does **not** reach into other domains' code (the only sanctioned cross-domain
  import in the whole module is `network_infrastructure/tls_inspect` → `certificates_identity`,
  and both READMEs document that "ownership note").
- **Division of labor vs. `cloud_thirdparty` (documented, not code-coupled).**
  `bucket_discovery` here finds bucket *references as a byproduct* of the OSINT sweep (from
  URL strings already fetched) and does a light access check. The **dedicated** deep
  permutation-at-scale and permission classification is `cloud_thirdparty/bucket_enum.py` +
  `bucket_perms.py`. `bucket_discovery`'s active check is scope-guarded and **fail-closed**:
  bucket hosts (`*.amazonaws.com`, …) are never on the target's own domain, so `ScopeGuard`
  rejects them all by default unless a specific host is added to `RECON_SCOPE_ALLOW` — it
  finds candidates and defers real scope-aware permission testing to `cloud_thirdparty`.
- **`exposed_vcs` validates content, never just status.** A 200 with an HTML SPA catch-all
  is *not* an exposure — a `.git/HEAD` returning a real `ref: refs/heads/...` is. Kinds with
  an explicit validator (`git`/`svn`/`env`/`ds_store`) must match it; kinds without one
  (`hg`/`bzr`/`config`/`backup`) point at config/archive/SQL files that are never HTML, so a
  **non-empty, non-HTML body** (rejecting the HTML soft-404 / catch-all, and honoring a
  non-HTML `Content-Type` when the server sends one) confirms them. Detection only — it never
  *dumps* the repo (that's exploitation).
- **`Leak` was promoted to `reconnaissance/models.py`.** Originally defined here, it moved up
  (alongside the already-generic `Finding`) once `cloud_thirdparty` needed the same shape —
  and is re-exported from this package's `models.py` so existing `from .models import Leak`
  imports keep working. Same generic-across-domains reasoning `Finding` already had.
- **Passive/Active tagging follows the module rule exactly.** `doc_metadata` (downloads the
  target's files) and `exposed_vcs` (probes the target's own paths) are the two `PASSIVE=False`
  techniques — both skipped under `--only-passive`. Everything else queries only third
  parties. `bucket_discovery` is `PASSIVE=True` overall with its active half gated on
  `ctx.only_passive`, the same split `network_infrastructure/cdn_waf_detect` uses.

## Output & telemetry

Standard convention: `Output/<host>/recon/content_discovery/<technique>.json` per technique
+ a consolidated `content_discovery.json`. Uses `request_count` (this domain does HTTP, like
`web_application`), incremented by the context's counted `get()` and by `record_request()`
for I/O done through a tool subprocess.

## Verified

- Import + CLI smoke (`python -c` on the orchestrator/CLI) — clean.
- `python -m reconnaissance.content_discovery --target example.com --only-passive` — 5
  techniques run, 0 failed, active techniques (`doc_metadata`, `exposed_vcs`) correctly
  skipped, per-technique + consolidated JSON written.
- `exposed_vcs._validate` unit cases (git/env validators, no-validator kinds confirming real
  artifacts, rejecting HTML catch-alls and empty bodies) — all pass.
- Wired into `recon.py` STEP 6; `recon.py --help` and import — clean.

## Deferred (not built this pass)

- A real search API path (SerpAPI/Bing key) behind an env var, upgrading `search_dorking`
  from best-effort to authoritative when a key is configured.
- Paste-site coverage beyond Pastebin (Ghostbin, GitHub Gists) once a reliable keyless
  search path exists.
- Feeding discovered URLs into `attack_surface.extract_all_attack_surfaces()` — the same
  cross-domain target-expansion every domain documents as "wired later, not this pass."
