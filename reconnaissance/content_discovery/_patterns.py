## _patterns.py
#
# content_discovery-specific bundled data: dork-query templates, cloud-bucket reference
# regexes + name-permutation affixes, and the exposed-VCS/config path list its Python
# fallbacks probe. Mirrors the role _patterns.py plays in the other four domains.
#
# NOTE: secret and sensitive-file regexes are deliberately NOT redefined here — this
# domain reuses attack_surface/_patterns.py's SECRET_PATTERNS and SENSITIVE_FILE_PATTERNS
# (already the repo's canonical set, already reused by web_application/js_recon.py).

from __future__ import annotations

import re

# ── Search-engine dork templates (technique #1) ─────────────────────────────────────
# `{domain}` is substituted at runtime. These are the highest-signal operator queries a
# human analyst would run — emitted as ready-to-run strings even when no search API is
# available (the honest core deliverable of this technique; see README limitations).
DORK_TEMPLATES = [
    "site:{domain}",
    "site:{domain} filetype:pdf",
    "site:{domain} filetype:xlsx OR filetype:xls OR filetype:csv",
    "site:{domain} filetype:docx OR filetype:doc",
    "site:{domain} filetype:txt OR filetype:log OR filetype:conf",
    "site:{domain} filetype:sql OR filetype:bak OR filetype:old",
    "site:{domain} filetype:env OR filetype:yml OR filetype:yaml",
    "site:{domain} inurl:admin OR inurl:login OR inurl:dashboard",
    "site:{domain} inurl:api OR inurl:swagger OR inurl:graphql",
    "site:{domain} intitle:\"index of\"",
    "site:{domain} intext:password OR intext:apikey OR intext:secret",
    "site:{domain} inurl:.git OR inurl:.env OR inurl:.svn",
    "site:pastebin.com {domain}",
    "site:github.com {domain}",
]

# ── Cloud-storage bucket reference regexes (technique #6) ───────────────────────────
# Applied against fetched page/JS bodies and the URL set wayback/search surfaced.
BUCKET_REF_PATTERNS = [
    # Virtual-hosted S3: <bucket>.s3.amazonaws.com plus the regional
    # <bucket>.s3.<region>.amazonaws.com / <bucket>.s3-<region>.amazonaws.com forms — the
    # region segment is OPTIONAL (the plain, region-less host is the common one, and the
    # old pattern required a region and so missed it entirely).
    (re.compile(r"([a-z0-9][a-z0-9.\-]{1,61}[a-z0-9])\.s3(?:[.\-][a-z0-9\-]+)?\.amazonaws\.com", re.IGNORECASE), "s3"),
    # Path-style S3: s3[.-<region>].amazonaws.com/<bucket>. The negative lookbehind stops a
    # virtual-hosted host (…<bucket>.s3.amazonaws.com/<key>) from having its object key
    # mis-read as a bucket name — a real path-style host is preceded by "//" or whitespace,
    # never by a "<label>." prefix.
    (re.compile(r"(?<![\w.\-])s3(?:[.\-][a-z0-9\-]+)?\.amazonaws\.com/([a-z0-9][a-z0-9.\-]{1,61}[a-z0-9])", re.IGNORECASE), "s3"),
    (re.compile(r"([a-z0-9][a-z0-9.\-]{1,61}[a-z0-9])\.storage\.googleapis\.com", re.IGNORECASE), "gcs"),
    (re.compile(r"(?<![\w.\-])storage\.googleapis\.com/([a-z0-9][a-z0-9._\-]{1,61}[a-z0-9])", re.IGNORECASE), "gcs"),
    (re.compile(r"([a-z0-9]{3,24})\.blob\.core\.windows\.net", re.IGNORECASE), "azure_blob"),
]

# Affixes used to permute likely bucket names from the target's registrable-domain label
# (e.g. "example" -> example-backups, example-dev, static-example, ...). Deliberately
# smaller than cloud_thirdparty/_patterns.BUCKET_PERMUTATION_AFFIXES — this technique is
# a byproduct of a broader OSINT sweep, not the dedicated deep-permutation engine (that's
# cloud_thirdparty/bucket_enum.py's job).
BUCKET_PERMUTATION_AFFIXES = [
    "", "-backup", "-backups", "-dev", "-staging", "-prod", "-assets", "-static",
    "-media", "-uploads", "-data", "-logs", "-public", "-private", "-files", "-cdn",
    "backup-", "dev-", "staging-", "static-", "assets-", "cdn-",
]

# Per-provider hostname templates a permuted <name> is checked against.
BUCKET_HOST_TEMPLATES = {
    "s3": "{name}.s3.amazonaws.com",
    "gcs": "{name}.storage.googleapis.com",
    "azure_blob": "{name}.blob.core.windows.net",
}

# ── Exposed-VCS / config probe paths (technique #7) ─────────────────────────────────
# Paths appended to the target root and fetched directly. Kept as a bundled constant
# (small enough not to need a wordlists/ file, same call network_infrastructure made for
# its port lists).
EXPOSED_VCS_PATHS = [
    ("/.git/HEAD", "git"),
    ("/.git/config", "git"),
    ("/.git/index", "git"),
    ("/.gitignore", "git"),
    ("/.svn/entries", "svn"),
    ("/.svn/wc.db", "svn"),
    ("/.hg/requires", "hg"),
    ("/.bzr/README", "bzr"),
    ("/.env", "env"),
    ("/.env.local", "env"),
    ("/.env.production", "env"),
    ("/.env.bak", "env"),
    ("/.DS_Store", "ds_store"),
    ("/config.php.bak", "config"),
    ("/wp-config.php.bak", "config"),
    ("/web.config.bak", "config"),
    ("/backup.zip", "backup"),
    ("/backup.tar.gz", "backup"),
    ("/db.sql", "backup"),
    ("/.htpasswd", "config"),
]

# Validators that confirm an exposed path is the real thing, not a soft-404 / SPA catch-all
# that returns 200 for everything. Keyed by kind.
VCS_CONTENT_VALIDATORS = {
    "git": re.compile(r"^(ref:\s+refs/|[0-9a-f]{40})", re.MULTILINE),  # .git/HEAD is a ref or a raw sha
    "svn": re.compile(r"(dir|file)\n|svn:|sqlite format", re.IGNORECASE),
    "env": re.compile(r"^\s*[A-Z0-9_]+\s*=", re.MULTILINE),
    "ds_store": re.compile(r"Bud1", re.IGNORECASE),  # .DS_Store magic
}

# Content-Type / extension hints for which discovered URLs are worth downloading for
# doc_metadata (technique #5).
DOC_EXTENSIONS = (".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".jpg", ".jpeg", ".png", ".tiff")
