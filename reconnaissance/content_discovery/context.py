## context.py
#
# ContentReconContext: the shared state every content_discovery technique reads from and
# writes to. Mirrors the other domains' contexts (request-count telemetry, discovered-
# state accumulators) but built around a shared HTTP session for third-party queries
# (crt.sh-style APIs, Wayback CDX, GitHub search, document downloads).

from __future__ import annotations

import threading
from typing import Any, Dict, List, Optional

import requests

from .._config import RECON_HTTP_TIMEOUT, RECON_USER_AGENT, log
from .._helpers import ScopeGuard, dedup_preserve_order, normalize_url
from ..models import Finding
from ..tools.registry import ToolRegistry, get_registry
from .models import BucketRef, ContentProfile, DiscoveredURL, DocMetadata, Leak, VcsExposure


class ContentReconContext:
    """Per-target shared context. Not thread-safe for writes by default — techniques
    that run concurrently access shared collections via the provided helper methods,
    which are internally synchronized."""

    def __init__(
        self,
        target: str,
        registry: Optional[ToolRegistry] = None,
        only_passive: bool = False,
        timeout: float = RECON_HTTP_TIMEOUT,
        extra_scope_allow: Optional[List[str]] = None,
    ) -> None:
        self.target = target.strip().rstrip("/").lower()
        # A bare registrable domain even if a URL was passed in — most techniques here
        # query by domain (dorks, CDX `*.<domain>/*`, GitHub `<domain>`), not by URL.
        self.domain = self.target.split("://")[-1].split("/")[0].split(":")[0]
        self.only_passive = only_passive
        self.registry = registry or get_registry()
        self.timeout = timeout

        # Instantiated like every domain. ENFORCED only by the active techniques that
        # actually touch the target/bucket (exposed_vcs, bucket_discovery's access
        # check) via self.scope.guard(...) — the passive third-party queries deliberately
        # don't gate on it, same stance domain_dns takes for resolver-mediated lookups.
        self.scope = ScopeGuard([self.domain], extra_allow=extra_scope_allow)

        self._lock = threading.Lock()
        self.request_count = 0

        self.session = requests.Session()
        self.session.headers.update({"User-Agent": RECON_USER_AGENT})

        self.profile = ContentProfile(domain=self.domain)
        self._url_index: Dict[str, DiscoveredURL] = {}  # keyed by normalized url

        self.results: Dict[str, Dict[str, Any]] = {}

    # ── request-counted HTTP helper ─────────────────────────────────────────────────
    def get(self, url: str, **kwargs) -> Optional[requests.Response]:
        """Thread-safe request-counted GET. Returns None on any request exception
        (folded into one 'couldn't fetch' outcome, like the other domains' fetch
        helpers). kwargs pass through to requests (timeout defaulted here)."""
        kwargs.setdefault("timeout", self.timeout)
        with self._lock:
            self.request_count += 1
        try:
            return self.session.get(url, **kwargs)
        except requests.RequestException as e:
            log.debug(f"  GET {url} failed: {e}")
            return None

    def record_request(self) -> None:
        """Thread-safe request-count increment for I/O done outside get() (e.g. a tool
        subprocess call that itself hits the network)."""
        with self._lock:
            self.request_count += 1

    # ── shared-state accumulators ──────────────────────────────────────────────────
    def add_url(self, url: str, source: str = "", status: Optional[int] = None, content_type: str = "") -> None:
        key = normalize_url(url)
        with self._lock:
            existing = self._url_index.get(key)
            if existing is None:
                rec = DiscoveredURL(url=url, source=source, status=status, content_type=content_type)
                self._url_index[key] = rec
                self.profile.urls.append(rec)
            else:
                if status is not None:
                    existing.status = status
                if content_type:
                    existing.content_type = content_type

    def get_urls(self) -> List[str]:
        """The combined URL set discovered so far (used by doc_metadata/bucket_discovery
        to read the wayback+search_dorking output from the prior layer)."""
        with self._lock:
            return dedup_preserve_order(u.url for u in self.profile.urls)

    def add_leak(self, leak: Leak) -> None:
        with self._lock:
            self.profile.leaks.append(leak)

    def add_doc_metadata(self, doc: DocMetadata) -> None:
        with self._lock:
            self.profile.doc_metadata.append(doc)

    def add_bucket(self, bucket: BucketRef) -> None:
        with self._lock:
            self.profile.buckets.append(bucket)

    def add_vcs_exposure(self, exposure: VcsExposure) -> None:
        with self._lock:
            self.profile.vcs_exposures.append(exposure)

    def add_finding(self, finding: Finding) -> None:
        with self._lock:
            self.profile.findings.append(finding)

    def set_result(self, technique: str, data: Dict[str, Any]) -> None:
        with self._lock:
            self.results[technique] = data
