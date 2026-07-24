# Plan — `reconnaissance/` (master design record)

> **What this file is.** `plan.md` records *the plan we planned with* — goals, the design
> decisions we made and **why**, alternatives we weighed, and what we deliberately deferred.
> `README.md` records *what actually exists and how to run it*. When these two disagree in
> future, the README describes reality; this file explains the intent behind it.
>
> ← operational docs: [README.md](README.md)

---

## 1. Goal

Turn the pipeline's single hand-fed `TARGET_URL` into a **full asset map** of the target —
every domain, subdomain, live host, endpoint, cert, and DNS fact — so nothing on the real
attack surface goes untested downstream (`attack_surface/` → `zap.ZAPScanner` →
`main_attack.py`). Recon is the "STEP −1" target-expansion layer in front of the existing
pipeline (see README §5).

## 2. Overall strategy: documentation-first, then build domain-by-domain

We deliberately wrote **all eight domain READMEs first** (a professional recon playbook),
fixing the architecture before writing any collectors. Then we built domains one at a time,
each verified end-to-end against a real target before the next was started. Build order
followed the phase model (discovery domains first):

| Order | Domain | Status |
|---|---|---|
| 1 | `web_application/` | ✅ built (17 techniques) — the reference template |
| 2 | `domain_dns/` | ✅ built (9 techniques) |
| 3 | `certificates_identity/` | ✅ built (4 techniques) |
| 4 | `network_infrastructure/` | ✅ built (11 techniques) |
| 5 | `cloud_thirdparty/` | ✅ built (6 techniques) |
| 6 | `content_discovery/` | ✅ built (7 techniques) |
| — | `bench/` | ✅ built (multi-site benchmark harness for web_application) |
| — | `email_people_osint`, `aggregation_correlation` | planned (README-only) |

**Six of the eight domains are built and wired into repo-root `recon.py`**, which runs
them in phase-model order against one target. The two still README-only are the
human-OSINT and correlation domains; the cross-domain target-expansion (fanning each
built domain across every discovered subdomain) also remains documented-not-wired.

`web_application/` was built first and richest, so it became the **template** every later
domain copied: same technique-module contract, same orchestrator base, same output
convention. `certificates_identity/` is the smallest clean example of that template.

## 3. Shared architecture decisions (and why)

- **Uniform technique-module contract** — every technique is a module exposing
  `NAME`, `PASSIVE`, `DEPENDS_ON`, `TOOLS`, and `run(ctx) -> dict`. *Why:* lets the
  orchestrator treat all techniques identically (discover, dependency-sort, run, isolate
  failures) with zero per-technique special-casing.
- **One shared orchestrator (`_orchestrator_base.py`)** — `load_techniques()` +
  `topological_layers()` (Kahn's algorithm) are domain-agnostic and reused by every
  domain's `orchestrator.py`. *Why:* dependency ordering + concurrent-within-a-layer
  execution is identical logic everywhere; duplicating it would drift.
- **Hybrid tool-optional engine (`tools/registry.py` + `tools/catalog.py`)** — each
  technique tries a Primary external tool, then Alternatives, then an **always-available
  pure-Python fallback**. *Why:* the system must run with zero installs (portable,
  reproducible), while automatically getting stronger when better tools are present — no
  code change, detected at runtime. `tools.md` is the hand-maintained registry doc;
  `catalog.py` is its machine-readable twin.
- **Passive/Active semantics, defined precisely** — a technique is `PASSIVE` if it sends
  **zero *additional* requests beyond the single unavoidable baseline**. *Why:* a web app
  or a live cert genuinely can't be observed without one touch; pretending otherwise would
  make `--only-passive` either useless or dishonest. This single rule is applied
  identically to `web_application/http_probe`'s one GET and `certificates_identity/
  cert_inspect`'s one TLS handshake.
- **`ScopeGuard` enforced only where drift is possible** — enforced in `web_application/`
  (crawling / vhost-fuzzing / redirects can wander to an unintended host), **not** in
  `domain_dns/` or `certificates_identity/` (DNS is third-party-mediated or targets
  `ctx.target`'s own zone by construction; a TLS handshake targets `ctx.target`). *Why:*
  scope-guarding operations that are in-scope by construction adds no safety and false
  complexity. `ctx.scope` is still instantiated everywhere for consistency.
- **Output convention** — `Output/<hostname>/recon/<domain>/<technique>.json` per
  technique + a consolidated `Output/<hostname>/recon/<domain>.json`, all via
  `scan/layout.py` helpers (`write_json_atomic`, `target_folder_from_url`, `utc_now_iso`,
  `build_run_id`). *Why:* reuse the pipeline's existing `Output/<host>/` convention rather
  than invent a parallel one.
- **Telemetry named for what it counts** — `request_count` (web, HTTP requests) vs
  `query_count` (dns/certs, DNS/TLS/CT-log operations). *Why:* these are genuinely
  different operations; a fake-uniform name would obscure that. Kept as real dataclass
  fields on every Result class.

## 4. The coherence pass (why each fix)

Built across separate sessions, the three domains individually worked but accumulated
drift. An independent fresh-read audit (not from memory) surfaced concrete, file-referenced
findings — fixed as A–G:

- **A.** `CertContext` → `CertReconContext` — restore the `XxxReconContext` naming pattern.
- **B.** web's `resolve()` → `resolve_url()` — it collided *in name* with
  `DnsReconContext.resolve()`, which does a real DNS query; web's does URL-join, no I/O.
- **C.** Fixed a **false docstring claim** in `domain_dns/context.py` (asserted zone
  transfer was scope-guarded in `zone_transfer.py`; grep proved it never was). Replaced
  with the same honest policy certs already stated correctly.
- **D.** Fixed a real **telemetry undercount**: WHOIS (RDAP/socket) and takeover HTTP
  verification did network I/O outside `resolve()`, invisible to `query_count`. Added
  `record_query()`.
- **E.** Made `ReconResult.request_count` a real dataclass field (was a post-hoc "bonus
  attribute" `to_dict()` never emitted) — matching how the other two domains already did it.
- **F.** Added `RECON_TLS_TIMEOUT` — certs no longer silently derives its timeout from
  `RECON_DNS_TIMEOUT * 2` (two unrelated domains shouldn't be implicitly coupled).
- **G.** `web_application/cli.py`'s `--http-timeout` stopped mutating a module-level global
  and is now threaded per-call — safe now that `recon.py` and `bench/` call
  `run_web_recon()` multiple times per process.

**Deliberately *not* "fixed"** (real differences, not drift): `request_count` vs
`query_count`; `--hosts` (URLs) vs `--domains` (bare domains) CLI flags; `domain_dns`'s
unique `resolvers` param; each domain's own accumulator vocabulary. Forcing uniformity here
would reduce clarity, not improve it.

## 5. `recon.py` — the single entry point (two locked decisions)

- **Location: repo root** (`recon.py`) — matches the existing `main.py` / `run_e2e.py` /
  `report_html.py` convention of root-level orchestration scripts.
- **Single target, all six built domains** — runs `domain_dns` → `certificates_identity`
  → `web_application` → `network_infrastructure` → `cloud_thirdparty` → `content_discovery`
  (phase-model order) against the *one* given target. It does **not** fan the later domains
  out across every subdomain `domain_dns` finds (wikipedia.org alone found 753 in testing —
  that cross-domain target-expansion is documented but deliberately not wired; blind fan-out
  makes runtime unpredictable).
- Writes `Output/<hostname>/recon/summary.json` — a lightweight this-run summary, **not**
  the full `asset_inventory.json` schema (that's the not-yet-built `aggregation_correlation`
  domain with its own scope/scoring logic; a partial imitation would be worse than clearly
  not claiming to be it).
- One domain failing entirely never aborts the others — same philosophy each orchestrator
  already uses internally per-technique.

## 6. Verification approach

- Each domain verified end-to-end against a real target (testfire.net) before moving on.
- `tests/test_recon_{web,dns,certs}.py` are **pure-logic, no-network, no-external-tool**
  unit tests wired to `pytest.ini`'s `testpaths = tests`.
- Live-network / multi-site correctness validation is `bench/`'s job (see
  [bench/plan.md](bench/plan.md)) — deliberately kept out of `pytest`.

## 7. Deferred (documented, not built)

- The five remaining domains (network/content/email/cloud/aggregation).
- Cross-domain target expansion (subdomains → per-host web recon).
- The full `asset_inventory.json` schema + scope validation + risk scoring.
- Wiring recon output into `main.py` / `run_e2e.py`.
