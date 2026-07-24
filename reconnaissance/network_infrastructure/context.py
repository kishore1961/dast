## context.py
#
# NetworkReconContext: the shared state every network_infrastructure technique reads
# from and writes to. Mirrors CertReconContext's/DnsReconContext's role (probe-count
# telemetry, discovered-state accumulators) but built around raw sockets/ports instead
# of TLS handshakes or DNS resolution.

from __future__ import annotations

import socket
import threading
from typing import Any, Dict, List, Optional

from .._config import RECON_PORT_SCAN_TIMEOUT, log
from .._helpers import ScopeGuard
from ..models import Finding
from ..tools.registry import ToolRegistry, get_registry
from .models import HostNetworkProfile, PortResult


class NetworkReconContext:
    """Per-target shared context. Not thread-safe for writes by default — techniques
    that run concurrently access shared collections via the provided helper methods,
    which are internally synchronized."""

    def __init__(
        self,
        target: str,
        registry: Optional[ToolRegistry] = None,
        only_passive: bool = False,
        timeout: float = RECON_PORT_SCAN_TIMEOUT,
        extra_scope_allow: Optional[List[str]] = None,
    ) -> None:
        self.target = target.strip().rstrip(".").lower()
        self.only_passive = only_passive
        self.registry = registry or get_registry()
        self.timeout = timeout

        self.ips: List[str] = self._resolve_ips(self.target)
        # Unlike DNS/cert recon (where the connection target IS the recon target by
        # construction, so ScopeGuard is instantiated but not actively enforced), this
        # domain DOES enforce it: port scanning/traceroute touch resolved IPs directly,
        # and a shared/CDN IP can belong to another tenant entirely — see
        # network_infrastructure/README.md's "Legal & scope caution". Seeding with the
        # target's own currently-resolved IPs (not arbitrary IPs found later, e.g.
        # traceroute hops) is what "in scope" means here.
        self.scope = ScopeGuard([self.target, *self.ips], extra_allow=extra_scope_allow)

        self._lock = threading.Lock()
        self.probe_count = 0

        self.profile = HostNetworkProfile(host=self.target, ips=self.ips)
        self._ports: Dict[str, PortResult] = {}  # keyed "proto:port"

        self.results: Dict[str, Dict[str, Any]] = {}

    @staticmethod
    def _resolve_ips(target: str) -> List[str]:
        try:
            socket.inet_aton(target)
            return [target]  # already an IP literal
        except OSError:
            pass
        try:
            infos = socket.getaddrinfo(target, None)
            seen: List[str] = []
            for info in infos:
                ip = info[4][0]
                if ip not in seen:
                    seen.append(ip)
            return seen
        except socket.gaierror as e:
            log.warning(f"  ⚠ Could not resolve {target}: {e}")
            return []

    def record_probe(self) -> None:
        """Thread-safe probe-count increment for any socket/subprocess I/O a
        technique does outside the helpers below."""
        with self._lock:
            self.probe_count += 1

    # ── scope-gated connect helper ─────────────────────────────────────────────────
    def scoped_ips(self) -> List[str]:
        """The subset of ctx.ips that pass the scope guard — port scanning/probing
        should always iterate this, never ctx.ips directly."""
        return [ip for ip in self.ips if self.scope.guard(ip)]

    # ── shared-state accumulators ──────────────────────────────────────────────────
    def add_port(self, result: PortResult) -> PortResult:
        """Merge a port observation into the shared table (keyed by protocol+port) so
        later techniques — e.g. service_fingerprint after port_scan_tcp — update the
        same PortResult instead of creating a duplicate entry. Returns the stored
        (possibly merged) instance."""
        key = f"{result.protocol}:{result.port}"
        with self._lock:
            existing = self._ports.get(key)
            if existing is None:
                self._ports[key] = result
                self.profile.ports.append(result)
                return result
            if result.state != "unknown":
                existing.state = result.state
            existing.service = result.service or existing.service
            existing.version = result.version or existing.version
            existing.banner = result.banner or existing.banner
            return existing

    def get_ports(self, protocol: str = "tcp", state: Optional[str] = None) -> List[PortResult]:
        with self._lock:
            ports = [p for p in self.profile.ports if p.protocol == protocol]
        if state is not None:
            ports = [p for p in ports if p.state == state]
        return ports

    def add_finding(self, finding: Finding) -> None:
        with self._lock:
            self.profile.findings.append(finding)

    def set_result(self, technique: str, data: Dict[str, Any]) -> None:
        with self._lock:
            self.results[technique] = data
