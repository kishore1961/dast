## context.py
#
# PeopleReconContext: the shared state every email_people_osint technique reads from and
# writes to. Mirrors content_discovery/context.py's role (request-count telemetry, a
# shared HTTP session, discovered-state accumulators) — this domain is HTTP-and-a-little-
# SMTP driven, so it uses request_count like the web/content/cloud domains.
#
# The one thing specific to this domain: several techniques (email_harvest, employee_enum,
# contact_discovery) all want the SAME small set of the target's own pages (/about, /team,
# /contact, ...). people_pages() fetches that set exactly once, thread-safely caches it,
# and hands every caller the cached bodies — so three techniques scraping people-data
# don't triple-fetch the site. First caller pays the (counted) request cost; the rest read
# the cache for free. That's why those three techniques carry no DEPENDS_ON between them:
# the cache, not a dependency edge, is what makes the fetch happen once.

from __future__ import annotations

import threading
from typing import Any, Dict, List, Optional

import requests

from .._config import RECON_HTTP_TIMEOUT, RECON_USER_AGENT, log
from .._helpers import ScopeGuard, dedup_preserve_order
from ..models import Finding
from ..tools.registry import ToolRegistry, get_registry
from ._patterns import PEOPLE_PAGE_PATHS
from .models import (
    BreachRecord, Employee, EmailAddress, PeopleProfile, SocialProfile,
)


class PeopleReconContext:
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
        # A bare registrable domain even if a URL was passed in — every technique here
        # keys off the domain (email @domain, social handle from the domain label, MX of
        # the domain), not a specific URL path.
        self.domain = self.target.split("://")[-1].split("/")[0].split(":")[0]
        self.only_passive = only_passive
        self.registry = registry or get_registry()
        self.timeout = timeout

        # Instantiated like every domain. ENFORCED only by the one active technique that
        # actually touches the target (smtp_verify, against the domain's own MX) via
        # self.scope.guard(...) — the passive third-party/page-scrape queries don't gate
        # on it, the same stance content_discovery and domain_dns take.
        self.scope = ScopeGuard([self.domain], extra_allow=extra_scope_allow)

        self._lock = threading.Lock()
        self.request_count = 0

        self.session = requests.Session()
        self.session.headers.update({"User-Agent": RECON_USER_AGENT})

        self.profile = PeopleProfile(domain=self.domain)
        self._email_index: Dict[str, EmailAddress] = {}  # keyed by lowercased address
        self.results: Dict[str, Dict[str, Any]] = {}

        # people_pages() cache (single-fetch, see module docstring).
        self._pages: Optional[Dict[str, str]] = None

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
        subprocess or an SMTP probe that itself hits the network)."""
        with self._lock:
            self.request_count += 1

    # ── shared page cache (single-fetch across scraping techniques) ─────────────────
    def people_pages(self) -> Dict[str, str]:
        """Fetch the target's people-bearing pages (PEOPLE_PAGE_PATHS) exactly once and
        return {url: text}. Thread-safe: concurrent callers in the same layer block on
        the first fetch rather than racing it, so the pages are fetched (and counted)
        once. Non-200s and unreachable paths are simply absent from the returned map."""
        with self._lock:
            if self._pages is not None:
                return self._pages
            # Mark as in-progress by building into a local, then publishing under lock at
            # the end — but the fetches themselves are I/O, so we hold the lock for the
            # whole thing deliberately: the alternative (releasing, letting a second
            # thread also fetch) is exactly the double-fetch this method exists to avoid.
            pages: Dict[str, str] = {}
            base = f"https://{self.domain}"
            for path in PEOPLE_PAGE_PATHS:
                url = base + path
                self.request_count += 1
                try:
                    resp = self.session.get(url, timeout=self.timeout, allow_redirects=True)
                except requests.RequestException as e:
                    log.debug(f"  people_pages GET {url} failed: {e}")
                    continue
                if resp is not None and resp.status_code == 200 and resp.text:
                    pages[resp.url] = resp.text
            self._pages = pages
            return pages

    # ── shared-state accumulators ───────────────────────────────────────────────────
    def add_email(self, address: str, source: str = "", name: str = "", generated: bool = False) -> None:
        key = address.strip().lower()
        if not key or "@" not in key:
            return
        with self._lock:
            existing = self._email_index.get(key)
            if existing is None:
                rec = EmailAddress(address=key, source=source, name=name, generated=generated)
                self._email_index[key] = rec
                self.profile.emails.append(rec)
            else:
                # Enrich in place: a real observation beats a generated one; a known name
                # beats a blank one.
                if existing.generated and not generated:
                    existing.generated = False
                    existing.source = source or existing.source
                if name and not existing.name:
                    existing.name = name

    def get_emails(self, domain_only: bool = True) -> List[str]:
        """Discovered addresses so far. domain_only keeps just @<target-domain> ones
        (what email_pattern/breach_lookup/smtp_verify want); False returns everything."""
        with self._lock:
            addrs = [e.address for e in self.profile.emails]
        if domain_only:
            addrs = [a for a in addrs if a.endswith("@" + self.domain)]
        return dedup_preserve_order(addrs)

    def add_employee(self, employee: Employee) -> None:
        with self._lock:
            # Dedup on (name, role) — the same person can legitimately appear on both a
            # /team and a /leadership page.
            for e in self.profile.employees:
                if e.name.lower() == employee.name.lower():
                    if not e.role and employee.role:
                        e.role = employee.role
                    if not e.profile_url and employee.profile_url:
                        e.profile_url = employee.profile_url
                    return
            self.profile.employees.append(employee)

    def get_employees(self) -> List[Employee]:
        with self._lock:
            return list(self.profile.employees)

    def add_social(self, profile: SocialProfile) -> None:
        with self._lock:
            self.profile.social_profiles.append(profile)

    def add_breach(self, breach: BreachRecord) -> None:
        with self._lock:
            self.profile.breaches.append(breach)

    def add_phones(self, phones: List[str]) -> None:
        with self._lock:
            existing = set(self.profile.phones)
            for p in phones:
                if p not in existing:
                    self.profile.phones.append(p)
                    existing.add(p)

    def add_addresses(self, addresses: List[str]) -> None:
        with self._lock:
            existing = set(self.profile.addresses)
            for a in addresses:
                if a not in existing:
                    self.profile.addresses.append(a)
                    existing.add(a)

    def add_finding(self, finding: Finding) -> None:
        with self._lock:
            self.profile.findings.append(finding)

    def set_result(self, technique: str, data: Dict[str, Any]) -> None:
        with self._lock:
            self.results[technique] = data
