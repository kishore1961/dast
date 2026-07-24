## _patterns.py
#
# cloud_thirdparty-specific bundled data: bucket-name permutation affixes, SaaS/CI-CD
# subdomain candidate labels + their confirmation signatures, cloud-key regexes, and the
# metadata-endpoint reference table. Mirrors the role _patterns.py plays in the other
# built domains — its own small constants, not imported from content_discovery/
# network_infrastructure (see this package's README "Related" section for why).
#
# NOTE: generic secret regexes are deliberately NOT redefined here — key_leaks.py reuses
# attack_surface/_patterns.py's SECRET_PATTERNS (the repo's canonical set) and only adds
# CLOUD_KEY_PATTERNS below for cloud-provider-specific shapes not already covered there.

from __future__ import annotations

import re

# ── Bucket-name permutation (technique #1) ──────────────────────────────────────────
# Applied to the target's registrable-domain label (e.g. "example" from example.com).
# Capped at runtime by RECON_CLOUD_BUCKET_LIMIT — bucket namespaces are global, so this
# is deliberately a curated high-signal list, not an exhaustive brute force.
BUCKET_PERMUTATION_AFFIXES = [
    "", "-backup", "-backups", "-dev", "-development", "-staging", "-stage", "-prod",
    "-production", "-assets", "-static", "-media", "-uploads", "-upload", "-data",
    "-logs", "-log", "-public", "-private", "-files", "-file", "-cdn", "-www", "-web",
    "-app", "-api", "-db", "-database", "-archive", "-old", "-test", "-internal",
    "backup-", "backups-", "dev-", "staging-", "prod-", "static-", "assets-", "cdn-",
    "media-", "data-", "files-", "www-", "app-", "api-",
]

# Per-provider hostname templates a permuted <name> is checked against.
BUCKET_HOST_TEMPLATES = {
    "s3": "{name}.s3.amazonaws.com",
    "gcs": "{name}.storage.googleapis.com",
    "azure_blob": "{name}.blob.core.windows.net",
}

# ── SaaS instance detection (technique #4) ──────────────────────────────────────────
SAAS_SUBDOMAIN_LABELS = [
    "jira", "confluence", "jenkins", "gitlab", "git", "bitbucket", "sonar", "sonarqube",
    "grafana", "kibana", "nexus", "artifactory", "teamcity", "bamboo", "wiki",
    "portal", "helpdesk", "support", "status", "monitoring",
]

# Response markers (checked against status-line/headers/first ~4KB of body) that confirm
# a product, keyed by the same label used above for the subdomain guess. Best-effort —
# a match here confirms "this product is running here," not "it's misconfigured."
SAAS_SIGNATURE_MARKERS = {
    "jira": [r"X-AJS-Version", r"/rest/api/2/serverInfo", r"Atlassian Jira"],
    "confluence": [r"X-Confluence-Request-Time", r"Atlassian Confluence"],
    "jenkins": [r"X-Jenkins", r"/login\?from=", r"Jenkins ver\."],
    "gitlab": [r"X-Gitlab-", r"gitlab-.*\.css", r"GitLab Community Edition|GitLab Enterprise Edition"],
    "git": [r"gitea|gogs|GitList"],
    "bitbucket": [r"X-AREQUESTID", r"Atlassian Bitbucket"],
    "sonar": [r"SonarQube"], "sonarqube": [r"SonarQube"],
    "grafana": [r"Grafana", r"/public/build/"],
    "kibana": [r"kbn-name", r"Kibana"],
    "nexus": [r"Nexus Repository Manager"],
    "artifactory": [r"X-Artifactory-", r"JFrog Artifactory"],
    "teamcity": [r"TeamCity"],
    "bamboo": [r"Atlassian Bamboo"],
}

# ── Dev/staging environment detection (technique #5) ────────────────────────────────
DEVSTAGE_SUBDOMAIN_LABELS = [
    "dev", "development", "staging", "stage", "test", "testing", "uat", "qa", "demo",
    "preview", "beta", "alpha", "sandbox", "ci", "build", "deploy", "jenkins-ci",
    "gitlab-ci", "old", "legacy", "internal", "preprod", "pre-prod",
]

# ── Cloud-provider-specific key/secret shapes (technique #6) ────────────────────────
# Layered on top of (not replacing) attack_surface/_patterns.py's SECRET_PATTERNS.
CLOUD_KEY_PATTERNS = [
    (re.compile(r"AKIA[0-9A-Z]{16}"), "aws_access_key_id"),
    (re.compile(r"ASIA[0-9A-Z]{16}"), "aws_temp_access_key_id"),
    (re.compile(r'(?:aws)?_?secret_?access_?key["\s:=]+["\']?([A-Za-z0-9/+=]{40})["\']?', re.IGNORECASE), "aws_secret_access_key"),
    (re.compile(r'"type"\s*:\s*"service_account"'), "gcp_service_account_json"),
    (re.compile(r'"private_key_id"\s*:\s*"[0-9a-f]{40}"'), "gcp_service_account_json"),
    (re.compile(r"AIza[0-9A-Za-z\-_]{35}"), "gcp_api_key"),
    (re.compile(r"DefaultEndpointsProtocol=https?;AccountName=[^;]+;AccountKey=[A-Za-z0-9+/=]{40,}", re.IGNORECASE), "azure_storage_connection_string"),
    (re.compile(r"(?:https?://)?[a-z0-9\-]+\.blob\.core\.windows\.net/[^\s\"'<>]*\?sv=[^\s\"'<>]+", re.IGNORECASE), "azure_sas_token_url"),
    (re.compile(r"SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}"), "sendgrid_api_key"),
    (re.compile(r"[0-9]{9,12}-[0-9A-Za-z_]{32}\.apps\.googleusercontent\.com"), "gcp_oauth_client_id"),
]

# ── Cloud metadata endpoints (technique #3) — recorded as a reference, never queried ─
CLOUD_METADATA_ENDPOINTS = {
    "s3": ("AWS", "169.254.169.254 (IMDS, http://169.254.169.254/latest/meta-data/)"),
    "gcs": ("GCP", "169.254.169.254 (http://169.254.169.254/computeMetadata/v1/, requires Metadata-Flavor: Google header)"),
    "azure_blob": ("Azure", "169.254.169.254 (http://169.254.169.254/metadata/instance, requires Metadata: true header)"),
}
