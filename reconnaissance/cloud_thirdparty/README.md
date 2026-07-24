# Cloud & Third-party Exposure Reconnaissance

← Back to [reconnaissance/](../README.md)

> **Status: implemented.** All 6 techniques below have real code — see
> [Architecture & how to run](#architecture--how-to-run). `plan.md` in this directory is
> the build plan this implementation followed, kept for reference.

## Purpose

A modern organization's attack surface is as much *cloud and SaaS* as it is the main web
application. Data sits in S3/Azure Blob/GCS buckets; code and CI/CD run on GitHub Actions,
Jenkins, GitLab; project data lives in Jira and Confluence; secrets end up in JS bundles.
Cloud & third-party recon finds these **off-app** assets — the ones that aren't
`www.target.com` but are still owned by (and dangerous to) the target.

Its purpose in security testing: cloud misconfigurations (world-readable buckets, exposed
management consoles, leaked cloud keys) are among the **most common high-severity findings**
in real assessments, and they're often invisible to a scanner pointed only at the main web
app. This domain also produces the data the agentic exploitation stage needs for **SSRF
correlation** — knowing which cloud metadata endpoints exist makes a later SSRF finding far
more impactful.

## Passive vs Active

- **Passive:** bucket-name permutation + candidate generation, the Azure Blob DNS
  existence check (DNS is third-party-resolver-mediated, same convention `domain_dns`
  relies on), the cloud-metadata static lookup, and the DNS half of SaaS/dev-staging
  subdomain discovery.
- **Active:** the actual HTTP touch — bucket permission/listing testing, the HTTP
  confirmation step for SaaS/dev-staging candidates, and fetching the target's own
  homepage+JS for leaked-key scanning.

**What `--only-passive` actually allows in this domain:** `bucket_enum`, `metadata_map`,
and `key_leaks` run unconditionally (the last is the "one unavoidable baseline fetch",
same reasoning `http_probe`/`cert_inspect` use elsewhere). `saas_exposure` and
`cicd_devstage` still run — candidate subdomains still get DNS-resolved — but their HTTP
confirmation step is skipped internally (same gating shape
`network_infrastructure/cdn_waf_detect.py` established). `bucket_perms` is skipped
entirely, since testing access is inherently active.

## Techniques

Every technique follows the same **hybrid tool-optional model** established in the other
built domains: try its Primary tool, then Alternatives, then an always-available Python
fallback — see [Tools & installation](#tools--installation) and
[reconnaissance/tools.md](../tools.md#8-cloud--third-party--full-tool-tables) for full
install commands.

| # | Technique | What it is | Why it matters (purpose) | P/A | Primary → Alt → Python fallback | Output produced | Feeds downstream |
|---|---|---|---|---|---|---|---|
| 1 | **Bucket enumeration** | Find S3/Azure Blob/GCS buckets by permutation | Public buckets leak files, backups, and sometimes secrets | P | `s3scanner` → `cloud_enum` → permutation + Azure-only DNS existence check (see note below) | Bucket candidate list | Permission testing (#2) |
| 2 | **Bucket permission testing** | Test list/read access (and, opt-in, write) on found buckets | A listable or writable bucket is a direct high-sev finding | A | — → `s3scanner` → `boto3` unsigned client (AWS) / raw HTTP (Azure/GCS) | Access matrix per bucket | Findings |
| 3 | **Cloud metadata reachability** | Note cloud metadata endpoints (169.254.169.254, etc.) for **confirmed** providers | Records the payoff target for a later SSRF finding | P | — → — → static lookup table, zero requests | Metadata-endpoint reference | SSRF correlation in agentic stage |
| 4 | **SaaS misconfiguration** | Find exposed Jira/Confluence/Jenkins/GitLab instances | Misconfigured SaaS leaks tickets, code, build secrets | P/A | `nuclei` → — → DNS probe + gated HTTP confirm + signature match | Exposed-SaaS list | Findings |
| 5 | **CI/CD & dev/staging exposure** | Find exposed build dashboards and non-prod environments | Non-prod is weaker and leaks prod secrets/config | P/A | `nuclei` → — → DNS probe + gated HTTP confirm (shares plumbing with #4) | Dev/staging host list | New (weaker) hosts noted |
| 6 | **Leaked cloud keys/tokens** | Find cloud API keys/tokens in the target's own delivered JS/HTML | Live keys grant direct access to cloud resources | P | — → `gitleaks`/`trufflehog` (documented, not wired) → homepage+JS fetch + regex (shared `SECRET_PATTERNS` + own `CLOUD_KEY_PATTERNS`) | Key list + provider | Findings |

**A real, empirically-confirmed limitation, not hidden** (see technique 1): DNS
existence-checking only works for Azure Blob. `*.s3.amazonaws.com` and
`*.storage.googleapis.com` are wildcard-DNS-routed — *any* candidate name resolves
regardless of whether the bucket exists (verified directly against live AWS/GCS
infrastructure during this build), because both validate bucket existence at the HTTP
layer (the `Host` header), not DNS. `*.blob.core.windows.net` genuinely reflects
per-account DNS allocation, so Azure candidates get a real, zero-request existence
filter; S3/GCS candidates are emitted unconfirmed and resolved together with access in
technique 2's single active round-trip instead.

## Scope & write-testing policy

Bucket namespaces are **global and shared** — a permutation guess might belong to an
unrelated tenant, not the target. Every `CloudBucket` record tracks a `source`:

- **`"reference"`** — the bucket hostname was found literally linked in the target's own
  pages/JS → treated as target-owned, `bucket_perms` tests it by default.
- **`"permutation"`** — guessed by affixing the domain label → **not** tested by default.
  `bucket_perms` records it but skips the access check unless the exact bucket host is
  added to `RECON_SCOPE_ALLOW`, going through the same `ScopeGuard.guard()` fail-closed
  check `network_infrastructure` uses for IP scope.

**Verified live during this build:** a full run against `testfire.net` generated 46
permutation-guessed bucket candidates; with no scope override, `bucket_perms` checked 0
of them. Adding the exact host to `RECON_SCOPE_ALLOW` made `bucket_perms` check exactly
that one bucket and skip the other 45 — the gate works as designed, not just in theory.

**Write-testing is off by default** (`RECON_CLOUD_ALLOW_WRITE_TEST=false`). Even when
enabled, it only ever runs against a bucket that already passed the scope check above
**and** already showed `listable`/`public` read access — mirrors
`email_people_osint`'s planned `smtp_verify.py` "gated behind explicit opt-in" precedent.
When enabled, it uploads one uniquely-named marker object and deletes it immediately —
never leaves anything behind. AWS uses `boto3`; Azure uses a raw anonymous `PUT`; **GCS
write-testing is never attempted** — anonymous, unauthenticated writes to GCS aren't
achievable via a plain REST call (it needs OAuth or a pre-signed URL), and this domain
says so rather than faking a negative result.

## What this feeds downstream

- **Bucket/SaaS/dev-env findings** are among the highest-severity items in the report and
  populate the inventory's `cloud_assets[]` (buckets) and `leaks[]` (key_leaks) fields.
- **Cloud metadata endpoint data** is stored so the agentic exploitation stage
  (`main_attack.py`) can correlate a discovered SSRF with a real, reachable metadata
  target — turning "possible SSRF" into "SSRF that reaches AWS/GCP/Azure credentials."
- **Exposed dev/staging hosts** are noted as additional (and usually softer) targets.
- **Leaked cloud keys** are recorded (never used) for the report.

## Tools & installation

Full per-tool install commands and what's already installed in a given environment live
in the shared registry:
**[reconnaissance/tools.md](../tools.md#8-cloud--third-party--full-tool-tables)**.
`boto3` (AWS bucket testing) is already a hard dependency — nothing to install for that
path. Nothing needs to be installed to run this system at all: every technique has a
pure-Python fallback (stdlib `socket`, `requests`, `boto3`, `dnspython` — all already
dependencies) that needs zero external tools; installing `s3scanner`/`cloud_enum`/`nuclei`
strengthens results automatically.

## Architecture & how to run

```
reconnaissance/cloud_thirdparty/
├── context.py             # CloudReconContext: shared session, scope enforcement,
│                             probe_subdomain_candidates() (shared by #4/#5), accumulators
├── models.py               # CloudBucket, SaasInstance, DevStageHost, MetadataEndpointRef,
│                             CloudThirdPartyProfile, CloudReconResult
├── orchestrator.py          # run_cloud_recon(): dependency-ordered, concurrent, isolated
├── cli.py, __main__.py
├── _patterns.py               # bucket affixes/host templates, SaaS/devstage subdomain
│                                labels + signature markers, CLOUD_KEY_PATTERNS,
│                                CLOUD_METADATA_ENDPOINTS
├── plan.md                     # the build plan this implementation followed
└── techniques/
    ├── bucket_enum.py            # #1
    ├── bucket_perms.py           # #2 — the scope + write-testing policy lives here
    ├── metadata_map.py           # #3
    ├── saas_exposure.py          # #4
    ├── cicd_devstage.py          # #5 — shares ctx.probe_subdomain_candidates() with #4
    └── key_leaks.py               # #6
```

**Run it:**

```bash
python -m reconnaissance.cloud_thirdparty --target testfire.net
python -m reconnaissance.cloud_thirdparty --target testfire.net --only-passive
python -m reconnaissance.cloud_thirdparty --target testfire.net --techniques bucket_enum,bucket_perms
RECON_SCOPE_ALLOW=mybucket.s3.amazonaws.com python -m reconnaissance.cloud_thirdparty --target testfire.net
```

**How it works:** same model as
[network_infrastructure/](../network_infrastructure/README.md#architecture--how-to-run) —
dependency-ordered layers (`_orchestrator_base.topological_layers()`, shared across all
built domains), one technique's failure never aborts the run, `--only-passive` skips
every `PASSIVE = False` technique. The `DEPENDS_ON` graph resolves into exactly two
layers:
- **Layer 1** (no deps, run concurrently): `bucket_enum`, `saas_exposure`,
  `cicd_devstage`, `key_leaks`
- **Layer 2** (depend on layer 1): `bucket_perms`, `metadata_map` (both need
  `bucket_enum`'s candidates)

**Performance note, found and fixed during this build:** `bucket_enum`'s DNS existence
check and `probe_subdomain_candidates()`'s subdomain resolution both run through a
`ThreadPoolExecutor` (not sequentially) — an early sequential version of the bucket-name
DNS sweep (~200 candidates × 3 providers = 600 lookups) took over two minutes; the fixed,
concurrent version (plus dropping the meaningless S3/GCS DNS lookups entirely, see the
technique 1 limitation above) completes in a few seconds.

**Verified against a live target during this build:** a full run against `testfire.net`
generated 46 bucket-name candidates via permutation, ran `nuclei`-backed SaaS/dev-stage
scans (capped at 60s each so a slow/template-less scan never blocks the rest of the run),
found one reachable non-prod host (`demo.testfire.net`), and correctly identified zero
cloud-metadata references (no bucket was ever *confirmed* to exist — an important
distinction the metadata_map technique enforces, see technique 3's note). A follow-up run
with an explicit `RECON_SCOPE_ALLOW` entry proved the scope-gated `bucket_perms` check
works end-to-end. All 6 techniques completed with zero failures in both runs.

**Output:** `Output/<hostname>/recon/cloud_thirdparty/<technique>.json` per technique,
plus a consolidated `Output/<hostname>/recon/cloud_thirdparty.json` — same convention as
the other built domains.

**Env knobs** (see repo-root `.env.example`): `RECON_CLOUD_BUCKET_LIMIT` (default 200 —
caps permutation combinations; bucket namespaces are global, so this stays a curated
sweep, not exhaustive brute force), `RECON_CLOUD_ALLOW_WRITE_TEST` (default `false`,
explicit opt-in — see Scope & write-testing policy above).

## Legal & scope caution

Cloud and SaaS assets are frequently hosted on **third-party infrastructure**, which
raises two issues: (1) the cloud *provider's* terms may restrict scanning even when the
*data* is your target's — know the provider's rules; and (2) bucket-name permutation can
hit buckets belonging to *other tenants* — this is why `bucket_perms` **does not test
permutation-guessed buckets by default**, only ones explicitly scoped in via
`RECON_SCOPE_ALLOW` or literally referenced by the target's own pages. Write-testing is
**off by default** and, even enabled, only ever targets a bucket that already passed
scope validation and already showed public/listable access — see
[Scope & write-testing policy](#scope--write-testing-policy) above for exactly what the
code does, not just what this section says it should do. Using a discovered key beyond
proving it's valid, or writing to a bucket outside an authorized engagement, is
exploitation, not recon.

## Related

- [content_discovery/](../content_discovery/README.md) — repo/JS secret scanning that
  surfaces many cloud keys and bucket references (different "where": third-party places,
  vs. this domain's own-target-delivered-assets focus for `key_leaks`).
- [network_infrastructure/](../network_infrastructure/README.md) — cloud-provider
  fingerprinting (via ASN) that this domain doesn't duplicate; this domain identifies
  provider from bucket-hostname signals instead, a different and complementary source.
- [aggregation_correlation/](../aggregation_correlation/README.md) — where cloud assets
  are scored and the SSRF-correlation data is stored for the agentic stage.
- `plan.md` (this directory) — the implementation plan this build followed.
