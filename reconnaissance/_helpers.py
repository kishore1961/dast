## _helpers.py
#
# Pure-logic utilities shared by every recon domain: host/URL normalization, the scope
# guard (fail-closed authorization check before any active request), dedup helpers, and
# response similarity hashing (used for soft-404 / wildcard-vhost calibration).

from __future__ import annotations

import hashlib
import ipaddress
import re
from typing import Iterable, List, Optional, Sequence
from urllib.parse import urlparse, urlunparse

from ._config import RECON_SCOPE_ALLOW, RECON_SCOPE_DENY, log


def normalize_url(url: str) -> str:
    """Strip fragments and trailing slashes (except bare root) for dedup purposes."""
    parsed = urlparse(url)
    path = parsed.path or "/"
    if len(path) > 1 and path.endswith("/"):
        path = path.rstrip("/")
    return urlunparse((parsed.scheme, parsed.netloc, path, parsed.params, parsed.query, ""))


def host_of(url_or_host: str) -> str:
    """Extract a bare hostname (no port) from a URL or host:port string."""
    if "://" in url_or_host:
        netloc = urlparse(url_or_host).netloc
    else:
        netloc = url_or_host
    return netloc.split("@")[-1].split(":")[0].lower()


def _host_matches_pattern(host: str, pattern: str) -> bool:
    pattern = pattern.strip().lower()
    if not pattern:
        return False
    # CIDR pattern, matched against the host only if it's already an IP literal.
    if "/" in pattern:
        try:
            network = ipaddress.ip_network(pattern, strict=False)
            return ipaddress.ip_address(host) in network
        except ValueError:
            return False
    if pattern.startswith("*."):
        suffix = pattern[1:]  # keep leading "."
        return host == pattern[2:] or host.endswith(suffix)
    return host == pattern


class ScopeGuard:
    """Fail-closed in/out-of-scope check for active recon requests.

    Built from the target itself (host + registrable-domain wildcard) plus any
    RECON_SCOPE_ALLOW/RECON_SCOPE_DENY entries from _config. Deny always wins.
    See reconnaissance/aggregation_correlation/README.md's "Legal & scope caution" —
    this class is the enforcement point that section describes.
    """

    def __init__(self, seed_targets: Sequence[str], extra_allow: Optional[Iterable[str]] = None):
        self.allow: List[str] = list(RECON_SCOPE_ALLOW) + list(extra_allow or [])
        self.deny: List[str] = list(RECON_SCOPE_DENY)
        for t in seed_targets:
            h = host_of(t)
            if h:
                self.allow.append(h)
                # Allow sibling subdomains of the seed target's registrable domain too,
                # e.g. seeding with app.example.com also allows other.example.com.
                parts = h.split(".")
                if len(parts) >= 2:
                    self.allow.append("*." + ".".join(parts[-2:]))

    def is_in_scope(self, url_or_host: str) -> bool:
        host = host_of(url_or_host)
        if not host:
            return False
        for pattern in self.deny:
            if _host_matches_pattern(host, pattern):
                return False
        if not self.allow:
            return False
        return any(_host_matches_pattern(host, pattern) for pattern in self.allow)

    def guard(self, url_or_host: str) -> bool:
        """Like is_in_scope(), but logs a warning when a request is blocked."""
        ok = self.is_in_scope(url_or_host)
        if not ok:
            log.warning(f"  ⛔ Out of scope, skipping: {url_or_host}")
        return ok


def dedup_preserve_order(items: Iterable[str]) -> List[str]:
    seen = set()
    out = []
    for item in items:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out


def response_signature(status: int, body: str, length_bucket: int = 50) -> str:
    """A coarse signature for comparing HTTP responses (soft-404 / wildcard-vhost
    calibration). Buckets body length so near-identical dynamic pages still collide,
    and hashes a body sample so wildly different content never collides by accident."""
    sample = body[:2000] if body else ""
    bucket = (len(body) // length_bucket) * length_bucket if body else 0
    digest = hashlib.sha1(sample.encode("utf-8", errors="ignore")).hexdigest()[:12]
    return f"{status}:{bucket}:{digest}"


def is_soft_404(baseline_signature: str, candidate_signature: str) -> bool:
    """True if a candidate response looks like the same 'not found' page the baseline
    (a request for a random, near-certainly-nonexistent path) produced."""
    return baseline_signature == candidate_signature


def raw_set_cookie_headers(resp) -> List[str]:
    """All Set-Cookie header values from a requests.Response, preserving duplicates.
    resp.headers.get("Set-Cookie") only returns one value even when a response sent
    multiple Set-Cookie headers, so this reaches into the underlying urllib3 response
    (which requests is built on) for the full list."""
    raw = getattr(resp, "raw", None)
    headers = getattr(raw, "headers", None)
    if headers is not None and hasattr(headers, "getlist"):
        values = headers.getlist("Set-Cookie")
        if values:
            return values
    single = resp.headers.get("Set-Cookie")
    return [single] if single else []


_JS_ENDPOINT_RE = re.compile(r"""["'](/[a-zA-Z0-9_\-./]{2,}?)["']""")


def extract_paths_from_text(text: str) -> List[str]:
    """Cheap path-looking-string extraction from JS/HTML text (used by js_recon /
    crawler fallbacks). Not a replacement for a real JS parser — a fast first pass."""
    if not text:
        return []
    return dedup_preserve_order(m for m in _JS_ENDPOINT_RE.findall(text) if len(m) < 200)
