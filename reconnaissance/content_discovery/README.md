# Content & Data Discovery

← Back to [reconnaissance/](../README.md) · design rationale & the plan this was built from: [plan.md](plan.md)

## Purpose

Organizations leak information about themselves in places they don't control: search-engine
indexes, public code repositories, paste sites, web archives, and the metadata baked into
documents they publish. Content & data discovery is the OSINT craft of **finding what the
target has already exposed** — hidden endpoints, internal paths, credentials, API keys,
usernames, and software versions — without probing the target's own infrastructure.

This is high-value, low-risk work. A single leaked API key in a public GitHub commit or an
exposed `.git` directory can be worth more than hours of active scanning, and it's entirely
passive.

## Passive vs Active

Almost everything here is **passive** — you query Google, GitHub, the Wayback Machine, and
document indexes, never the target. The main *active* edges are verifying a discovered
resource actually still exists on the target (e.g. confirming an exposed `.git/` responds)
and downloading the target's own published documents to strip their metadata.

## Techniques

| Technique | What it is | Why it matters (purpose) | P/A | Typical tools/methods | Output produced | Feeds downstream |
|---|---|---|---|---|---|---|
| **Search-engine dorking** | Advanced operator queries (`site:`, `filetype:`, `intitle:`, `inurl:`) | Surfaces indexed sensitive files, panels, and paths for free | P | Google/Bing/DDG operators, `googler` | Indexed URLs/files | New URLs → pipeline |
| **GitHub/GitLab/Bitbucket dorking** | Search public repos/commits for the org's secrets & code | Leaked keys, creds, internal hostnames, and source are common | P | `gitleaks`, `trufflehog`, GitHub code search | Leaked secrets + repos | Leaks tracker; cloud recon |
| **Paste-site monitoring** | Search Pastebin/Ghostbin/etc. for target data | Dumped configs, creds, and data land on paste sites | P | Paste-site search, monitoring feeds | Leaked snippets | Leaks tracker |
| **Cached / archived pages** | Pull historical URLs & content (Wayback, Google Cache) | Finds dead-but-live endpoints and old params no longer linked | P | `waybackurls`, `gau`, Wayback Machine | Historical URL set | URLs/params → `attack_surface/` |
| **Document metadata extraction** | Strip EXIF / Office doc properties from published files | Leaks usernames, software versions, and internal file paths | P/A | `exiftool`, `FOCA`, `metagoofil` | Author/version/path metadata | Email format; tech; usernames |
| **Cloud-storage bucket discovery** | Find public S3/Blob/GCS buckets referenced or guessable | Public buckets expose files, backups, and sometimes secrets | P/A | `gau`+grep, bucket permutation, `s3scanner` | Bucket URLs + access state | [cloud_thirdparty/](../cloud_thirdparty/README.md) |
| **Source-repo leaks (`.git`, `.env`)** | Detect exposed VCS dirs / config files on the target | Exposed `.git` can reconstruct the whole source; `.env` leaks creds | P/A | `git-dumper`, path checks | Source/config exposure | High-priority finding |

## What this feeds downstream

- **Discovered URLs and parameters** (dorks, Wayback, archives) join the target list for
  `attack_surface.extract_all_attack_surfaces()` — often finding endpoints active crawling
  never reaches because nothing links to them anymore.
- **Leaked secrets / keys** feed the inventory's `leaks[]` and
  [cloud_thirdparty/](../cloud_thirdparty/README.md) for validation.
- **Document metadata** (usernames, email formats, software versions) feeds
  [email_people_osint/](../email_people_osint/README.md) and tech fingerprinting.
- **Exposed `.git`/`.env`** is a finished finding routed straight to the report.

## Planned module layout (future code)

```
content_discovery/
├── __init__.py
├── search_dorking.py    # search-engine operator queries
├── code_dorking.py      # GitHub/GitLab/Bitbucket secret scanning (gitleaks/trufflehog)
├── paste_monitor.py     # paste-site search
├── wayback.py           # Wayback/gau historical URL collection
├── doc_metadata.py      # document download + exiftool/metagoofil metadata strip
└── exposed_vcs.py       # .git / .env / config exposure detection
```

Writes to `Output/<hostname>/recon/content_discovery/*.json`.

## Legal & scope caution

Dorking and archive/metadata reading are passive and safe. **Two cautions:** (1) *acting*
on a discovered secret (using a leaked key, dumping an exposed `.git`) crosses from recon
into exploitation and needs authorization; and (2) leaked data found in third-party repos
or pastes may belong to individuals or unrelated orgs — handle it under the engagement's
data-handling rules and don't exfiltrate more than needed to prove the finding.

## Related

- [cloud_thirdparty/](../cloud_thirdparty/README.md) — validates discovered buckets/keys.
- [email_people_osint/](../email_people_osint/README.md) — consumes usernames/email formats
  from document metadata.
- [web_application/](../web_application/README.md) — active crawling that complements these
  passive URL sources.
