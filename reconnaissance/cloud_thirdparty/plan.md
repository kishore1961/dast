# Build `reconnaissance/cloud_thirdparty/` (full implementation)

## Context

`cloud_thirdparty` follows the same architecture as the other built domains
(`domain_dns`, `certificates_identity`, `web_application`, `network_infrastructure`,
`content_discovery`). It's the "off-app assets" domain: cloud storage buckets, exposed
SaaS/CI-CD instances, dev/staging environments, cloud metadata endpoint mapping (for
later SSRF correlation), and cloud-flavored leaked keys found on the target's own
delivered assets. Per the README, cloud misconfigurations are "among the most common
high-severity findings" — this domain turns that from documentation into runnable code.

**Domain-isolation precedent, honored here too:** every built domain writes its own
`Output/<host>/recon/<domain>/*.json` with no direct runtime coupling to another domain's
code — the *only* exception in the whole module is `network_infrastructure/tls_inspect.py`
calling into `certificates_identity` directly, and that's because both READMEs explicitly
say so ("ownership note"). No such note exists between `content_discovery` and
`cloud_thirdparty` — the READMEs' "feeds downstream" language describes the
*data flow* `aggregation_correlation` will eventually wire (documented, not implemented,
per `reconnaissance/README.md` section 5), not a code import. So `cloud_thirdparty`
gets its **own** small `_patterns.py` (its own bucket-permutation/SaaS-signature/
cloud-key constants) exactly like `content_discovery` got its own rather than importing
`content_discovery`'s — same "own small parallel constants" precedent `domain_dns`/
`certificates_identity`/`network_infrastructure` all already set.

**No new required Python dependencies.** `boto3` (confirmed installed, 1.43.46) is
already a hard dependency — used as the AWS S3 Primary-tier Python path (unsigned client,
richer parsing/pagination than raw XML). Azure Blob / GCS checks use plain `requests`
against their public REST/anonymous-listing endpoints — no `azure-storage-blob` or
`google-cloud-storage` SDK exists in this repo and none is needed. `dnspython` (existing
dep) handles the passive bucket/SaaS-subdomain existence checks.

## Techniques (6, matches the README table 1:1 with the planned module layout) + layers

| # | key | P/A | DEPENDS_ON | Primary → Alt → Python fallback |
|---|---|---|---|---|
| 1 | `bucket_enum` | P | — | `s3scanner` → `cloud_enum` → permute the target's registrable-domain label against `_patterns.BUCKET_PERMUTATION_AFFIXES` (capped by `RECON_CLOUD_BUCKET_LIMIT`) and check **existence via DNS resolution** (dnspython) — passive by this repo's established convention (DNS queries are Passive everywhere, see `domain_dns/README.md`). No HTTP touch yet. |
| 2 | `bucket_perms` | A | `bucket_enum` | — → `s3scanner` → **AWS**: `boto3` unsigned client (`Config(signature_version=UNSIGNED)`) `list_objects_v2`/`head_bucket`, falling back to a raw virtual-hosted-style `GET` if `boto3` errors; **Azure**: anonymous `GET ?restype=container&comp=list`; **GCS**: anonymous `GET storage.googleapis.com/storage/v1/b/<bucket>/o`. Classifies `private / listable / public`. Write-testing (upload+delete a uniquely-named marker object) is a **separate, opt-in-only** path — see Scope & write-testing policy below. |
| 3 | `metadata_map` | P | `bucket_enum` | — → — → static lookup: when a bucket's provider is known (from #1/#2), record that provider's well-known metadata endpoint (`169.254.169.254` variants) as a *reference* — **never queried**. Zero new requests. |
| 4 | `saas_exposure` | P | — | `nuclei` (`-tags jira,confluence,jenkins,gitlab,...`) → — → resolve `_patterns.SAAS_SUBDOMAIN_LABELS` against the target's registrable domain (passive, DNS-mediated); for labels that resolve, an internally-gated HTTP probe (skipped under `--only-passive`, same pattern as `network_infrastructure/cdn_waf_detect`) matches response markers in `_patterns.SAAS_SIGNATURE_MARKERS` to confirm product + best-effort version. |
| 5 | `cicd_devstage` | P | — | `nuclei` (`-tags exposure,devops`) → — → same DNS-probe-then-gated-HTTP-confirm mechanic as #4, against `_patterns.DEVSTAGE_SUBDOMAIN_LABELS` (`dev.`, `staging.`, `ci.`, `jenkins.`, `build.`, `preview.`, …). Shares its subdomain-probe mechanic with #4 via one `ctx.probe_subdomain_candidates()` context helper — not a merged technique (different purpose/severity per the README's two separate rows), just shared plumbing. |
| 6 | `key_leaks` | P | — | — → `gitleaks`/`trufflehog` (documented Alts — they scan local clones, not remote URLs, so they're not auto-invokable in this pipeline; same "documented, not wired" precedent `cert_inspect.py` sets for `sslscan`/`testssl`) → fetch the target's homepage + its same-origin external JS files (one unavoidable baseline fetch, same `http_probe`/`cert_inspect` PASSIVE reasoning) and regex-match both `attack_surface/_patterns.SECRET_PATTERNS` (reused, not re-authored — same precedent `content_discovery/code_dorking.py` and `web_application/js_recon.py` set) **and** this domain's own `_patterns.CLOUD_KEY_PATTERNS` (AWS `AKIA`, GCP service-account JSON markers, Azure connection strings, ...). |

**Division of labor vs. `content_discovery`** (documented in both READMEs' Related
sections, not code-coupled): `content_discovery/bucket_discovery.py` and `code_dorking.py`
find bucket references and secrets *in third-party places* (JS/pages it already fetched,
public GitHub) as a byproduct of a broader OSINT sweep. `cloud_thirdparty` is the
*dedicated* domain — real permutation at scale, real permission classification, and
`key_leaks` specifically targets the target's *own delivered* JS/HTML rather than
third-party repos. Different "where," not duplicate work.

`topological_layers()` resolves to **2 layers** (same shape as every domain so far):
- **Layer 1**: `bucket_enum`, `saas_exposure`, `cicd_devstage`, `key_leaks`
- **Layer 2**: `bucket_perms`, `metadata_map` (both need `bucket_enum`'s candidates)

## Scope & write-testing policy (the one genuinely new design problem here)

Bucket namespaces are **global and shared** — a permutation guess (`{label}-backup.s3...`)
might belong to an unrelated tenant, not the target. Two different trust levels, tracked
via a `source` field on the bucket record:
- **`"reference"`** — the bucket hostname was found literally referenced by the target's
  own pages/JS (via `key_leaks`'/`content_discovery`-style extraction if present in fetched
  text) → treated as target-owned, `bucket_perms` tests it by default.
- **`"permutation"`** — guessed from affixing the domain label → **not** tested by default.
  `bucket_perms` records it but skips the access check
  (`"skipped": "guessed name — not in explicit scope"`) unless the exact bucket host is
  added to `RECON_SCOPE_ALLOW`, going through the existing `ScopeGuard.guard()` the same
  fail-closed way `network_infrastructure` enforces IP scope.

**Write-testing is off by default** (`RECON_CLOUD_ALLOW_WRITE_TEST=false`) and, even when
enabled, only ever runs against a bucket that already passed the scope check above and
already showed `listable`/`public` read access — mirrors `email_people_osint`'s planned
`smtp_verify.py` "gated behind explicit opt-in" precedent and the README's own legal
caution ("testing permissions... needs explicit authorization"). When enabled, the probe
uploads one uniquely-named, harmless marker object and deletes it immediately — never
leaves anything behind.

## New files (mirrors the five built/scaffolded domains exactly)

```
reconnaissance/cloud_thirdparty/
├── __init__.py            # from .context import CloudReconContext; from .orchestrator import run_cloud_recon
├── __main__.py             # sys.exit(main())
├── cli.py                  # --target/--domains, --techniques, --only-passive, --concurrency, --print-json
├── context.py               # CloudReconContext (+ probe_subdomain_candidates() helper shared by #4/#5)
├── models.py                 # CloudBucket, SaasInstance, DevStageHost, MetadataEndpointRef, CloudThirdPartyProfile, CloudReconResult
├── orchestrator.py            # run_cloud_recon() — same loop shape as the other four
├── _patterns.py                 # BUCKET_PERMUTATION_AFFIXES, SAAS_SUBDOMAIN_LABELS + SIGNATURE_MARKERS,
│                                  DEVSTAGE_SUBDOMAIN_LABELS, CLOUD_KEY_PATTERNS, CLOUD_METADATA_ENDPOINTS
├── README.md                     # rewritten from planned-only to implemented (same shape as network_infrastructure's)
├── plan.md                        # this plan, copied in on implementation
└── techniques/
    ├── __init__.py                # contract docstring
    ├── bucket_enum.py              # #1
    ├── bucket_perms.py             # #2
    ├── metadata_map.py             # #3
    ├── saas_exposure.py            # #4
    ├── cicd_devstage.py            # #5
    └── key_leaks.py                 # #6
```
(File names match the README's existing "Planned module layout" 1:1 — the only domain
so far where the planned filenames didn't need renaming to match technique keys.)

### `context.py` — `CloudReconContext`
Same shape as `NetworkReconContext`/`ContentReconContext`: `target`/`domain`, `registry`,
`scope` (`ScopeGuard([domain])`), `threading.Lock`-guarded `request_count`, shared
`requests.Session`, `profile` (`CloudThirdPartyProfile`), `results` dict,
`add_bucket`/`add_saas_instance`/`add_devstage_host`/`add_finding`/`set_result`
accumulators (dedup by name/hostname, same merge-not-duplicate pattern
`NetworkReconContext.add_port` established). One new shared helper both `saas_exposure`
and `cicd_devstage` call:
```python
def probe_subdomain_candidates(self, labels: list[str]) -> list[dict]:
    """DNS-resolve label.<domain> for each label (passive); for the ones that resolve,
    if not self.only_passive, GET the host and return (label, resolved, status, body)
    tuples for the caller's own signature matching."""
```

### `models.py`
Own dataclasses + reuse `Finding`/`Leak` from `reconnaissance.models` directly (`Leak` is
already generic — same reuse `content_discovery` established, no need for a second
`Leak`-shaped class). `CloudBucket(name, provider, url, access, source, write_tested)`,
`SaasInstance(subdomain, product, url, confirmed, version)`,
`DevStageHost(subdomain, url, confirmed)`, `MetadataEndpointRef(provider, endpoint)`,
`CloudThirdPartyProfile(domain, buckets[], saas_instances[], devstage_hosts[],
metadata_endpoints[], leaks[], findings[])`, `CloudReconResult(target, domain, run_id,
generated_at, profile, techniques_run, techniques_failed, errors, request_count)` — same
`to_dict()`/`all_findings` pattern as every other domain's result class.

### `orchestrator.py`
`_TECHNIQUE_MODULE_NAMES` = the 6 keys above. `run_cloud_recon(targets, techniques=None,
only_passive=False, concurrency=None)` — byte-for-byte the same layered
`ThreadPoolExecutor` loop as `run_content_recon`/`run_network_recon`,
`domain="cloud_thirdparty"`, `run_id` prefix `"recon-cloud"`.

## Shared-infra additions (small — most of the plumbing already exists)

- **`tools/catalog.py`**: **no new `TOOLS` entries** — `s3scanner`, `cloud_enum`,
  `gitleaks`, `trufflehog`, `nuclei` all already registered (from the
  `network_infrastructure`/`content_discovery` builds). Add 6 `TECHNIQUE_TOOLS` rows:
  ```python
  "bucket_enum":    {"primary": "s3scanner", "alternatives": ["cloud_enum"], "fallback": "python"},
  "bucket_perms":   {"primary": None, "alternatives": ["s3scanner"], "fallback": "python"},
  "metadata_map":   {"primary": None, "alternatives": [], "fallback": "python"},
  "saas_exposure":  {"primary": "nuclei", "alternatives": [], "fallback": "python"},
  "cicd_devstage":  {"primary": "nuclei", "alternatives": [], "fallback": "python"},
  "key_leaks":      {"primary": None, "alternatives": ["gitleaks", "trufflehog"], "fallback": "python"},
  ```
  `boto3` is a plain Python import inside `bucket_perms.py`'s fallback tier, not a
  `ToolRegistry`-managed tool — same treatment `cryptography`/`dnspython` already get
  elsewhere (they're hard deps used directly, never routed through the registry).
- **`_config.py` + `.env.example`**: `RECON_CLOUD_BUCKET_LIMIT` (default 200 — caps
  permutation combinations), `RECON_CLOUD_ALLOW_WRITE_TEST` (default `false`, opt-in bool).
  No new timeout constants needed — reuses `RECON_HTTP_TIMEOUT`/`RECON_DNS_TIMEOUT`.

## `reconnaissance/tools.md`

Insert `## 9. Cloud & Third-party — full tool tables` after content_discovery's section
(which becomes §8 once it's implemented — if `content_discovery`'s doc pass hasn't landed
yet when this is built, insert right after §7 Network and renumber accordingly), 6
per-technique tables in the established format. Remove the Cloud & Third-party TODO stub
from the "Other recon domains" scaffold section. No new install-matrix lines needed (all
tools already listed from prior builds) — just cite `boto3` as "already a hard dependency,
used directly for AWS bucket testing."

## `cloud_thirdparty/README.md`

Rewrite from planned-only to implemented, same shape as `network_infrastructure/README.md`:
status banner, refreshed technique table with the `Primary → Alt → Python fallback`
column, `--only-passive` explanation (bucket/SaaS/devstage *existence* via DNS still runs;
the HTTP confirmation + all permission testing is skipped), architecture tree + run
examples, the **scope & write-testing policy** section (reference-vs-permutation trust
levels, write-test opt-in), and a strengthened legal caution reflecting the real behavior
now in code (never writes without explicit opt-in, never tests permutation-guessed buckets
without explicit scope allow-listing).

## Integration

- **`recon.py`**: add `STEP 6: cloud_thirdparty` (or the next free step number depending
  on `content_discovery`'s wiring status at build time), `ALL_DOMAINS` append, summary
  dict entry, argparse help text update — exact same pattern as the `network_infrastructure`
  STEP 4 addition already done this session.
- **`reconnaissance/README.md`**: flip Cloud & Third-party to ✅ built, update the domain
  count in the status banner and the `recon.py` section's domain-order description.

## Tests — `tests/test_recon_cloud.py`

Network-free, mirroring `test_recon_network.py`: models `to_dict()` round-trips;
`probe_subdomain_candidates()` DNS-resolution logic (mock `dns.resolver`); bucket
permutation generator produces expected affixed names capped at
`RECON_CLOUD_BUCKET_LIMIT`; `CLOUD_KEY_PATTERNS` matching on sample AWS/GCP/Azure key
shapes; the reference-vs-permutation scope-gating logic in `bucket_perms` (mock a
`"permutation"`-sourced bucket → access check skipped; a `"reference"`-sourced one →
tested); write-test opt-in gate (`RECON_CLOUD_ALLOW_WRITE_TEST` unset → never attempts
write even if read succeeded); catalog consistency (all 6 techniques' tool refs exist);
6 techniques load; 2-layer DAG (`bucket_enum` < `bucket_perms`/`metadata_map`);
passive/active split matches the table; CLI parsing. Plus a regression run of the other
recon test files after the catalog/config additions.

## Verification

1. `python -m reconnaissance.cloud_thirdparty --target testfire.net --only-passive --print-json`
   — confirm bucket/SaaS/devstage *candidate* discovery runs (DNS-only), `bucket_perms`
   is skipped entirely, `request_count` reflects DNS-only activity.
2. `python -m reconnaissance.cloud_thirdparty --target testfire.net` (full) — confirm
   `bucket_perms`/`metadata_map` run, any `"reference"`-sourced buckets get access-tested
   while `"permutation"`-sourced ones are correctly skipped without `RECON_SCOPE_ALLOW`,
   and per-technique + consolidated JSON land in `Output/testfire.net/recon/cloud_thirdparty/`.
3. `pytest tests/test_recon_cloud.py -v` passes (network-free, fast).
4. `pytest tests/ -q` — no regression across all recon suites after the catalog/config changes.
5. `python recon.py --target testfire.net --only-passive` — the orchestrator runs
   `cloud_thirdparty` as its new step and merges findings into `summary.json`.
