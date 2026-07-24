## _config.py
#
# Env-driven configuration shared by every recon domain (currently only
# web_application/, see reconnaissance/README.md). Mirrors the shape of
# attack_surface/_config.py so the two packages feel consistent, but the output root is
# Output/<hostname>/recon/ instead of Output/<hostname>/attack_surface/ (see
# reconnaissance/README.md section 5, "the documented hook").

import logging
import os
import re
from pathlib import Path
from urllib.parse import urlparse

from dotenv import load_dotenv

load_dotenv(override=True)

# ── Networking / politeness ──────────────────────────────────────────────
RECON_CONCURRENCY = int(os.getenv("RECON_CONCURRENCY", "8"))
RECON_HTTP_TIMEOUT = float(os.getenv("RECON_HTTP_TIMEOUT", "10"))
RECON_USER_AGENT = os.getenv(
    "RECON_USER_AGENT", "Mozilla/5.0 (compatible; DAST-Reconnaissance/1.0)"
)
RECON_MAX_RETRIES = int(os.getenv("RECON_MAX_RETRIES", "1"))

# ── DNS (domain_dns/) — separate from RECON_HTTP_TIMEOUT since DNS queries are
# typically much faster than HTTP requests ───────────────────────────────
RECON_DNS_TIMEOUT = float(os.getenv("RECON_DNS_TIMEOUT", "5"))
RECON_DNS_RESOLVERS = [r.strip() for r in os.getenv("RECON_DNS_RESOLVERS", "").split(",") if r.strip()]
# Optional — enables the historical/passive-DNS source folded into
# subdomain_enum_passive.py; skipped gracefully (not an error) when unset.
RECON_SECURITYTRAILS_API_KEY = os.getenv("RECON_SECURITYTRAILS_API_KEY", "")

# ── TLS (certificates_identity/) — its own constant rather than silently deriving
# from RECON_DNS_TIMEOUT (a coherence-pass fix: the two domains' configs shouldn't be
# implicitly coupled) ──────────────────────────────────────────────────────
RECON_TLS_TIMEOUT = float(os.getenv("RECON_TLS_TIMEOUT", "10"))

# ── Network (network_infrastructure/) — port scanning needs its own timeout/
# concurrency knobs: a per-port connect probe should time out much faster than an
# HTTP request, and benefits from far higher concurrency than RECON_CONCURRENCY's
# HTTP-politeness-oriented default of 8 ─────────────────────────────────────
RECON_PORT_SCAN_TIMEOUT = float(os.getenv("RECON_PORT_SCAN_TIMEOUT", "1.5"))
RECON_PORT_SCAN_CONCURRENCY = int(os.getenv("RECON_PORT_SCAN_CONCURRENCY", "50"))
RECON_PORT_TOP_N = int(os.getenv("RECON_PORT_TOP_N", "100"))
RECON_TRACEROUTE_MAX_HOPS = int(os.getenv("RECON_TRACEROUTE_MAX_HOPS", "30"))
RECON_TRACEROUTE_TIMEOUT = float(os.getenv("RECON_TRACEROUTE_TIMEOUT", "2"))
# Optional — enable exposure_search.py's Shodan/Censys REST lookups; skipped
# gracefully (not an error) when unset, same convention as RECON_SECURITYTRAILS_API_KEY.
RECON_SHODAN_API_KEY = os.getenv("RECON_SHODAN_API_KEY", "")
RECON_CENSYS_API_ID = os.getenv("RECON_CENSYS_API_ID", "")
RECON_CENSYS_API_SECRET = os.getenv("RECON_CENSYS_API_SECRET", "")

# ── Content discovery (content_discovery/) ──────────────────────────────────
# Optional — enables code_dorking.py's GitHub code search; skipped gracefully (not an
# error) when unset, same convention as the API keys above.
RECON_GITHUB_TOKEN = os.getenv("RECON_GITHUB_TOKEN", "")
# Caps how many rows wayback.py pulls from the Wayback CDX API (large domains can return
# hundreds of thousands of historical URLs).
RECON_WAYBACK_LIMIT = int(os.getenv("RECON_WAYBACK_LIMIT", "5000"))

# ── Cloud & third-party (cloud_thirdparty/) ─────────────────────────────────
# Caps how many permuted bucket-name candidates bucket_enum.py generates/resolves —
# bucket namespaces are global, so an unbounded permutation sweep is both slow and noisy.
RECON_CLOUD_BUCKET_LIMIT = int(os.getenv("RECON_CLOUD_BUCKET_LIMIT", "200"))
# Off by default. Even when true, bucket_perms.py only ever attempts a write-then-delete
# marker-object probe against a bucket that already (a) passed scope validation and
# (b) showed listable/public read access — see cloud_thirdparty/README.md's "Scope &
# write-testing policy". Gated behind explicit opt-in the same way domain_dns/
# email_people_osint's SMTP verification is.
RECON_CLOUD_ALLOW_WRITE_TEST = os.getenv("RECON_CLOUD_ALLOW_WRITE_TEST", "false").strip().lower() in ("1", "true", "yes")

# ── Email & people OSINT (email_people_osint/) ──────────────────────────────
# All optional. Skipped gracefully (not an error) when unset, same convention as the
# API keys above.
#   HUNTER: hunter.io domain-search — an Alt email source for email_harvest.
#   HIBP:   HaveIBeenPwned account API (paid) — the breach corpus for breach_lookup.
#           Without it breach_lookup reports "not checked", never a fake all-clear.
RECON_HUNTER_API_KEY = os.getenv("RECON_HUNTER_API_KEY", "")
RECON_HIBP_API_KEY = os.getenv("RECON_HIBP_API_KEY", "")
# Off by default. smtp_verify (active SMTP account enumeration against the target's own
# MX) does nothing unless this is set — the same explicit-opt-in gate cloud_thirdparty's
# write-test uses (RECON_CLOUD_ALLOW_WRITE_TEST). Only enable within engagement scope.
RECON_ALLOW_SMTP_VERIFY = os.getenv("RECON_ALLOW_SMTP_VERIFY", "false").strip().lower() in ("1", "true", "yes")

# ── Wordlists ─────────────────────────────────────────────────────────────
# Empty by default (not a domain-specific path — with 2+ recon domains now bundling
# their own wordlists, e.g. web_application's common-lite.txt and domain_dns's
# subdomains-lite.txt, there's no single sensible default directory). Set this to
# override with a full SecLists checkout or similar; when unset, _wordlists.py goes
# straight to each domain's own bundled wordlists/ directory with no warning.
_MODULE_DIR = os.path.dirname(os.path.abspath(__file__))
RECON_WORDLIST_DIR = os.getenv("RECON_WORDLIST_DIR", "")

# ── Tool overrides (see tools.md section 2, the httpx collision) ─────────
HTTPX_PD_BIN = os.getenv("HTTPX_PD_BIN", "")

# ── Scope ──────────────────────────────────────────────────────────────────
# Comma-separated allow/deny host patterns (exact host, "*.suffix" wildcard, or CIDR for
# IPs). Empty RECON_SCOPE_ALLOW means "derive scope from the target itself" (see
# _helpers.build_scope_guard). Fail-closed: RECON_SCOPE_DENY always wins over allow.
RECON_SCOPE_ALLOW = [s.strip() for s in os.getenv("RECON_SCOPE_ALLOW", "").split(",") if s.strip()]
RECON_SCOPE_DENY = [s.strip() for s in os.getenv("RECON_SCOPE_DENY", "").split(",") if s.strip()]

# ── Output directory (mirrors main.py's Output/<hostname>/ convention) ───
_REPO_ROOT = os.path.dirname(_MODULE_DIR)


def output_dir_for(target: str) -> str:
    """Output/<hostname>/recon/ for a given target URL — created on first use."""
    hostname = urlparse(target).netloc or re.sub(r"[^\w.\-]", "_", target)
    path = os.path.join(_REPO_ROOT, "Output", hostname, "recon")
    os.makedirs(path, exist_ok=True)
    return path


def domain_dir(target: str, domain: str) -> str:
    """Output/<hostname>/recon/<domain>/ (e.g. domain='web_application')."""
    path = os.path.join(output_dir_for(target), domain)
    os.makedirs(path, exist_ok=True)
    return path


logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)
log = logging.getLogger("reconnaissance")
