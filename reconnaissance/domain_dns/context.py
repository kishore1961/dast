## context.py
#
# DnsReconContext: the shared state every domain_dns technique reads from and writes
# to. Mirrors web_application/context.py's role (shared resolver/scope/discovered-state
# + query-count telemetry) but built around dnspython instead of requests.

from __future__ import annotations

import threading
from typing import Any, Dict, List, Optional

import dns.exception
import dns.resolver

from .._config import RECON_DNS_TIMEOUT, log
from .._helpers import ScopeGuard
from ..models import Finding
from ..tools.registry import ToolRegistry, get_registry
from .models import DomainProfile, SubdomainRecord


class DnsReconContext:
    """Per-target shared context. Not thread-safe for writes by default — techniques
    that run concurrently access shared collections via the provided helper methods
    (add_subdomain/add_finding/...), which are internally synchronized."""

    def __init__(
        self,
        target: str,
        registry: Optional[ToolRegistry] = None,
        only_passive: bool = False,
        resolvers: Optional[List[str]] = None,
        dns_timeout: float = RECON_DNS_TIMEOUT,
        extra_scope_allow: Optional[List[str]] = None,
    ) -> None:
        self.target = target.strip().rstrip(".").lower()
        self.only_passive = only_passive
        self.registry = registry or get_registry()
        self.scope = ScopeGuard([self.target], extra_allow=extra_scope_allow)

        self.resolver = dns.resolver.Resolver()
        if resolvers:
            self.resolver.nameservers = resolvers
        self.resolver.timeout = dns_timeout
        self.resolver.lifetime = dns_timeout

        self._lock = threading.Lock()
        self.query_count = 0

        self.profile = DomainProfile(domain=self.target)
        self._subdomain_index: Dict[str, SubdomainRecord] = {}

        # Populated by techniques/wildcard_detect.py; consumed by
        # techniques/subdomain_enum_active.py to filter out wildcard false positives.
        self.wildcard_baseline: List[str] = []

        self.results: Dict[str, Dict[str, Any]] = {}

    # ── DNS helpers (query counting + graceful error handling centralized here) ───
    def resolve(self, name: str, rdtype: str = "A", nameservers: Optional[List[str]] = None) -> List[str]:
        """Resolve `name`/`rdtype`. Returns an empty list on NXDOMAIN, no-answer, or a
        query failure — callers that need to distinguish those cases (rare) should use
        dnspython directly instead.

        Deliberately NOT scope-guarded, unlike web_application's ctx.get(): a DNS
        query is always mediated by a third-party resolver, never a direct request to
        the queried name's own infrastructure — asking about testfire.net's PTR record
        touches the reverse-DNS zone (in-addr.arpa), asking about its NS records'
        hostnames touches nothing at all. Applying HTTP-style scope blocking here is
        not just unnecessary, it actively breaks legitimate operations (confirmed via
        a real run: reverse_dns's PTR lookup on a discovered IP was incorrectly
        blocked because "117.137.61.65.in-addr.arpa" isn't part of the target's own
        scope — it was never supposed to be).

        Zone transfer (techniques/zone_transfer.py) is the one DNS operation that
        *does* directly touch infrastructure the target controls — but it isn't
        scope-guarded either, deliberately: it always requests ctx.target's own zone
        by construction (never anyone else's), so the target is inherently in-scope
        the same way it is for certificates_identity's live TLS handshake. ctx.scope
        is instantiated for consistency with web_application but not actively
        enforced anywhere in this domain — same conclusion certificates_identity's
        CertReconContext reaches for the identical reason.
        """
        with self._lock:
            self.query_count += 1
        try:
            resolver = self.resolver
            if nameservers:
                resolver = dns.resolver.Resolver(configure=False)
                resolver.nameservers = nameservers
                resolver.timeout = self.resolver.timeout
                resolver.lifetime = self.resolver.lifetime
            answer = resolver.resolve(name, rdtype)
            return [str(r).rstrip(".") for r in answer]
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers,
                dns.exception.Timeout, dns.exception.DNSException):
            return []
        except Exception as e:
            log.debug(f"  DNS query failed: {rdtype} {name} ({e})")
            return []

    def record_query(self) -> None:
        """Thread-safe query-count increment for techniques doing their own network
        I/O outside resolve() (e.g. whois_lookup.py's RDAP/socket calls,
        takeover.py's HTTP verification) — mirrors CertReconContext's method of the
        same name/purpose. Found via a coherence pass: without this, WHOIS and
        takeover-verification network activity was invisible to query_count."""
        with self._lock:
            self.query_count += 1

    # ── shared-state accumulators ──────────────────────────────────────────────────
    def add_subdomain(
        self, name: str, source: str = "", ips: Optional[List[str]] = None,
        cname: str = "", resolved: bool = False,
    ) -> SubdomainRecord:
        name = name.strip(".").lower()
        with self._lock:
            existing = self._subdomain_index.get(name)
            if existing:
                if ips:
                    existing.ips = sorted(set(existing.ips) | set(ips))
                if cname and not existing.cname:
                    existing.cname = cname
                existing.resolved = existing.resolved or resolved
                return existing
            record = SubdomainRecord(name=name, source=source, ips=ips or [], cname=cname, resolved=resolved)
            self._subdomain_index[name] = record
            self.profile.subdomains.append(record)
            return record

    def get_subdomain_names(self) -> List[str]:
        with self._lock:
            return list(self._subdomain_index.keys())

    def add_finding(self, finding: Finding) -> None:
        with self._lock:
            self.profile.findings.append(finding)

    def set_result(self, technique: str, data: Dict[str, Any]) -> None:
        with self._lock:
            self.results[technique] = data
