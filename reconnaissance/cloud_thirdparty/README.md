# Cloud & Third-party Exposure Reconnaissance

← Back to [reconnaissance/](../README.md)

## Purpose

A modern organization's attack surface is as much *cloud and SaaS* as it is the main web
application. Data sits in S3/Azure Blob/GCS buckets; code and CI/CD run on GitHub Actions,
Jenkins, GitLab; project data lives in Jira and Confluence; secrets end up in JS bundles and
public repos. Cloud & third-party recon finds these **off-app** assets — the ones that
aren't `www.target.com` but are still owned by (and dangerous to) the target.

Its purpose in security testing: cloud misconfigurations (world-readable buckets, exposed
management consoles, leaked cloud keys) are among the **most common high-severity findings**
in real assessments, and they're often invisible to a scanner pointed only at the main web
app. This domain also produces the data the agentic exploitation stage needs for **SSRF
correlation** — knowing which cloud metadata endpoints exist makes a later SSRF finding far
more impactful.

## Passive vs Active

- **Passive:** finding bucket/SaaS references in JS, repos, and DNS; matching IPs to cloud
  providers; discovering exposed dashboards indexed by search engines.
- **Active:** enumerating/permuting bucket names against cloud APIs, testing bucket
  permissions (list/read/write), and probing SaaS instances for exposure — all touch
  third-party infrastructure and need care around scope.

## Techniques

| Technique | What it is | Why it matters (purpose) | P/A | Typical tools/methods | Output produced | Feeds downstream |
|---|---|---|---|---|---|---|
| **Bucket enumeration** | Find S3/Azure Blob/GCS buckets by reference or permutation | Public buckets leak files, backups, and secrets | P/A | `s3scanner`, `cloud_enum`, permutation wordlists | Bucket list + provider | Permission testing |
| **Bucket permission testing** | Test list/read/write access on found buckets | A writable or listable bucket is a direct high-sev finding | A | AWS/Azure/GCP CLIs, `s3scanner` | Access matrix per bucket | Findings → aggregation |
| **Cloud metadata reachability** | Note cloud metadata endpoints (169.254.169.254, etc.) | Records the payoff target for a later SSRF finding | P | Provider fingerprint + docs | Metadata-endpoint map | **SSRF correlation** in agentic stage |
| **SaaS misconfiguration** | Find exposed Jira/Confluence/Jenkins/GitLab instances | Misconfigured SaaS leaks tickets, code, build secrets | P/A | Subdomain + path checks, `nuclei` | Exposed-SaaS list | Findings; more creds/endpoints |
| **CI/CD & dev/staging exposure** | Find exposed build dashboards and non-prod environments | Non-prod is weaker and leaks prod secrets/config | P/A | Subdomain patterns, dorks | Env/dashboard list | New (weaker) hosts → pipeline |
| **Leaked cloud keys/tokens** | Find API keys/tokens in repos & JS bundles | Live keys grant direct access to cloud resources | P | `trufflehog`, `gitleaks`, JS secret regex | Key list + provider | Validation; findings |

## What this feeds downstream

- **Bucket/SaaS/dev-env findings** are among the highest-severity items in the report and
  populate the inventory's `cloud_assets[]` and `leaks[]`.
- **Cloud metadata endpoint data** is stored so the agentic exploitation stage
  (`main_attack.py`) can correlate a discovered SSRF with a real, reachable metadata target
  — turning "possible SSRF" into "SSRF that reaches AWS credentials."
- **Exposed dev/staging hosts** become additional (and usually softer) `TARGET_URL`s for
  `attack_surface/` + ZAP.
- **Leaked keys** are validated (carefully, within scope) and reported.

## Planned module layout (future code)

```
cloud_thirdparty/
├── __init__.py
├── bucket_enum.py       # S3/Blob/GCS discovery + permutation
├── bucket_perms.py      # (active) list/read/write permission testing
├── metadata_map.py      # cloud metadata endpoint mapping for SSRF correlation
├── saas_exposure.py     # Jira/Confluence/Jenkins/GitLab exposure checks
├── cicd_devstage.py     # CI/CD dashboard + dev/staging discovery
└── key_leaks.py         # cloud key/token detection in repos & JS (shared w/ content_discovery)
```

Writes to `Output/<hostname>/recon/cloud_thirdparty/*.json`.

## Legal & scope caution

Cloud and SaaS assets are frequently hosted on **third-party infrastructure**, which raises
two issues: (1) the cloud *provider's* terms may restrict scanning even when the *data* is
your target's — know the provider's rules; and (2) bucket-name permutation can hit buckets
belonging to *other tenants* — scope-validate before testing permissions, and never
read/modify data in a bucket you can't confirm belongs to the target. Testing permissions,
probing SaaS, and validating leaked keys are **active** and need explicit authorization.
Using a discovered key beyond proving it's valid is exploitation.

## Related

- [content_discovery/](../content_discovery/README.md) — repo/JS secret scanning that
  surfaces many cloud keys and bucket references.
- [network_infrastructure/](../network_infrastructure/README.md) — cloud-provider
  fingerprinting that points here.
- [aggregation_correlation/](../aggregation_correlation/README.md) — where cloud assets are
  scored and the SSRF-correlation data is stored for the agentic stage.
