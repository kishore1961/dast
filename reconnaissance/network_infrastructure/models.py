## models.py
#
# Data shapes for network_infrastructure recon. Follows the same pattern established by
# domain_dns/models.py and certificates_identity/models.py — its own small dataclasses
# (not forced into reconnaissance/models.py's web_application-shaped
# HostProfile/ReconResult), reusing Finding as-is since it's already generic.

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional

from ..models import Finding


def _clean(d: Dict[str, Any]) -> Dict[str, Any]:
    return {k: v for k, v in d.items() if v not in (None, "", [], {})}


@dataclass
class PortResult:
    """One probed port and everything learned about it across port_scan_tcp/udp,
    service_fingerprint, and firewall_detect."""

    port: int
    protocol: str = "tcp"  # tcp | udp
    state: str = "unknown"  # open | closed | filtered | open|filtered
    service: str = ""
    version: str = ""
    banner: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return _clean(asdict(self))


@dataclass
class HostNetworkProfile:
    """Everything network_infrastructure recon learned about one target host."""

    host: str
    ips: List[str] = field(default_factory=list)
    asn: str = ""
    asn_org: str = ""
    ports: List[PortResult] = field(default_factory=list)
    os_guess: str = ""
    os_confidence: str = ""  # "heuristic" | "tool" | "" (untested)
    cdn: str = ""
    waf: str = ""
    cloud_provider: str = ""
    firewall_profile: str = ""
    tls_summary: Dict[str, Any] = field(default_factory=dict)  # folded in from certificates_identity
    exposure: Dict[str, Any] = field(default_factory=dict)  # Shodan/Censys passive hits
    findings: List[Finding] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "host": self.host,
            "ips": self.ips,
            "asn": self.asn,
            "asn_org": self.asn_org,
            "ports": [p.to_dict() for p in self.ports],
            "os_guess": self.os_guess,
            "os_confidence": self.os_confidence,
            "cdn": self.cdn,
            "waf": self.waf,
            "cloud_provider": self.cloud_provider,
            "firewall_profile": self.firewall_profile,
            "tls_summary": self.tls_summary,
            "exposure": self.exposure,
            "findings": [f.to_dict() for f in self.findings],
        }


@dataclass
class NetworkReconResult:
    """The consolidated output of a network_infrastructure run — parallels
    certificates_identity/models.py's CertIdentityResult."""

    target: str
    domain: str
    run_id: str
    generated_at: str
    profile: HostNetworkProfile
    techniques_run: List[str] = field(default_factory=list)
    techniques_failed: Dict[str, str] = field(default_factory=dict)
    errors: List[str] = field(default_factory=list)
    probe_count: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "target": self.target,
            "domain": self.domain,
            "run_id": self.run_id,
            "generated_at": self.generated_at,
            "profile": self.profile.to_dict(),
            "techniques_run": self.techniques_run,
            "techniques_failed": self.techniques_failed,
            "errors": self.errors,
            "probe_count": self.probe_count,
        }

    @property
    def all_findings(self) -> List[Dict[str, Any]]:
        return [f.to_dict() for f in self.profile.findings]

    @property
    def open_ports(self) -> List[int]:
        return sorted({p.port for p in self.profile.ports if p.state == "open"})
