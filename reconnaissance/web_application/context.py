## context.py
#
# WebReconContext: the shared state every technique module reads from and writes to.
# One context per target host. Holds the shared HTTP session (politeness config baked
# in), the tool registry, the scope guard, and cross-technique discovered data (e.g.
# crawler's URLs feed param_discovery/js_recon/api_discovery — see orchestrator.py's
# DEPENDS_ON handling).

from __future__ import annotations

import threading
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set
from urllib.parse import urljoin, urlparse

import requests

from .._config import RECON_HTTP_TIMEOUT, RECON_MAX_RETRIES, RECON_USER_AGENT, log
from .._helpers import ScopeGuard, host_of, normalize_url
from ..models import Finding, HostProfile, Param, TechFinding
from ..tools.registry import ToolRegistry, get_registry


class WebReconContext:
    """Per-target shared context. Not thread-safe for writes by default — techniques
    that run concurrently under the same context lock access to shared collections via
    the provided helper methods (record_url/add_tech/add_finding/...), which are
    internally synchronized."""

    def __init__(
        self,
        target: str,
        registry: Optional[ToolRegistry] = None,
        only_passive: bool = False,
        http_timeout: float = RECON_HTTP_TIMEOUT,
        user_agent: str = RECON_USER_AGENT,
        extra_scope_allow: Optional[List[str]] = None,
    ) -> None:
        self.target = target if "://" in target else f"http://{target}"
        self.host = host_of(self.target)
        self.only_passive = only_passive
        self.http_timeout = http_timeout
        self.registry = registry or get_registry()
        self.scope = ScopeGuard([self.target], extra_allow=extra_scope_allow)

        self.session = requests.Session()
        self.session.headers.update({"User-Agent": user_agent})
        self.session.verify = False  # recon targets are frequently self-signed/test hosts

        self._lock = threading.Lock()
        self.profile = HostProfile(host=self.host)

        # Cross-technique discovered state (populated as techniques run; read by
        # dependent techniques — see DEPENDS_ON in each technique module).
        self.crawled_urls: Set[str] = set()
        self.js_urls: Set[str] = set()
        self.forms: List[Dict[str, Any]] = []
        self.baseline_404_signature: Optional[str] = None
        self.wellknown: Dict[str, Any] = {}
        self.tech_names: Set[str] = set()

        # Populated by techniques/http_probe.py so later techniques (tech_fingerprint,
        # third_party, ...) can reuse the homepage fetch instead of re-requesting it.
        self.homepage_html: str = ""
        self.homepage_status: Optional[int] = None
        self.homepage_headers: Dict[str, str] = {}
        self.homepage_url: str = ""
        # Captured from http_probe's first request specifically, before the shared
        # session's cookie jar picks up any session cookie — a second request often
        # won't get Set-Cookie again once the server sees a valid session cookie
        # coming back. See techniques/cookies.py.
        self.homepage_set_cookie_headers: List[str] = []

        # Raw per-technique results, keyed by technique name — this is what
        # orchestrator.py writes out via _storage.save_technique_result.
        self.results: Dict[str, Dict[str, Any]] = {}

        # Total requests actually sent to the target (incremented once per attempt in
        # request(), including retries). Concrete evidence for how "gentle" a run was —
        # e.g. a --only-passive run against a real site should show this at or near 1.
        # Surfaced in the consolidated result and the bench harness's per-site summary.
        self.request_count: int = 0

    # ── HTTP helpers (politeness + scope guard centralized here) ──────────────────
    def resolve_url(self, path_or_url: str) -> str:
        """URL-join path_or_url against the target — no network I/O. Named
        resolve_url (not resolve) to avoid colliding in name with
        DnsReconContext.resolve(), which performs an actual DNS query — same word,
        unrelated meaning, found during a cross-domain coherence pass."""
        if path_or_url.startswith("http://") or path_or_url.startswith("https://"):
            return path_or_url
        return urljoin(self.target, path_or_url)

    def request(self, method: str, path_or_url: str, **kwargs) -> Optional[requests.Response]:
        url = self.resolve_url(path_or_url)
        if not self.scope.guard(url):
            return None
        kwargs.setdefault("timeout", self.http_timeout)
        kwargs.setdefault("allow_redirects", True)
        attempts = RECON_MAX_RETRIES + 1
        last_exc: Optional[Exception] = None
        for _ in range(attempts):
            try:
                with self._lock:
                    self.request_count += 1
                return self.session.request(method, url, **kwargs)
            except requests.RequestException as e:
                last_exc = e
        log.debug(f"  request failed: {method} {url} ({last_exc})")
        return None

    def get(self, path_or_url: str, **kwargs) -> Optional[requests.Response]:
        return self.request("GET", path_or_url, **kwargs)

    def post(self, path_or_url: str, **kwargs) -> Optional[requests.Response]:
        return self.request("POST", path_or_url, **kwargs)

    # ── shared-state accumulators ──────────────────────────────────────────────────
    def record_urls(self, urls: List[str], source: str = "") -> None:
        with self._lock:
            for u in urls:
                nu = normalize_url(self.resolve_url(u))
                if host_of(nu) == self.host:
                    self.crawled_urls.add(nu)

    def record_js_urls(self, urls: List[str]) -> None:
        with self._lock:
            for u in urls:
                self.js_urls.add(normalize_url(self.resolve_url(u)))

    def add_tech(self, tech: TechFinding) -> None:
        with self._lock:
            if tech.name not in self.tech_names:
                self.tech_names.add(tech.name)
                self.profile.tech.append(tech)

    def add_finding(self, finding: Finding) -> None:
        with self._lock:
            self.profile.findings.append(finding)

    def set_result(self, technique: str, data: Dict[str, Any]) -> None:
        with self._lock:
            self.results[technique] = data
