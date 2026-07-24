## models.py
#
# Data shapes for certificates_identity recon. Follows the same pattern established by
# domain_dns/models.py — its own small dataclasses (not forced into
# reconnaissance/models.py's web_application-shaped HostProfile/ReconResult), reusing
# Finding as-is since it's already generic.

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional

from ..models import Finding


def _clean(d: Dict[str, Any]) -> Dict[str, Any]:
    return {k: v for k, v in d.items() if v not in (None, "", [], {})}


@dataclass
class CertRecord:
    """One certificate as seen in a CT log (crt.sh/certspotter) — no live connection
    involved, just what's publicly logged."""

    common_name: str = ""
    sans: List[str] = field(default_factory=list)
    issuer: str = ""
    not_before: str = ""
    not_after: str = ""
    serial_number: str = ""
    source: str = ""  # crt.sh | certspotter
    is_wildcard: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return _clean(asdict(self))


@dataclass
class LiveCertInfo:
    """The certificate as actually served right now, from a live TLS handshake —
    distinct from CertRecord because CT logs can be stale or list certs no longer in
    use; this is ground truth for "what's serving traffic today"."""

    subject: str = ""
    issuer: str = ""
    sans: List[str] = field(default_factory=list)
    not_before: str = ""
    not_after: str = ""
    serial_number: str = ""
    signature_algorithm: str = ""
    key_type: str = ""
    key_size: Optional[int] = None
    days_until_expiry: Optional[int] = None
    hostname_matches: bool = True

    def to_dict(self) -> Dict[str, Any]:
        return _clean(asdict(self))


@dataclass
class CertificateProfile:
    """Everything certificates_identity recon learned about one target domain."""

    domain: str
    ct_records: List[CertRecord] = field(default_factory=list)
    live_cert: Optional[LiveCertInfo] = None
    live_cipher: str = ""
    live_protocol: str = ""
    weak_protocols_confirmed: List[str] = field(default_factory=list)
    protocol_downgrade_testable: Dict[str, bool] = field(default_factory=dict)
    mtls_required: Optional[bool] = None  # None = inconclusive, see mtls_detect.py
    findings: List[Finding] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "domain": self.domain,
            "ct_records": [c.to_dict() for c in self.ct_records],
            "live_cert": self.live_cert.to_dict() if self.live_cert else None,
            "live_cipher": self.live_cipher,
            "live_protocol": self.live_protocol,
            "weak_protocols_confirmed": self.weak_protocols_confirmed,
            "protocol_downgrade_testable": self.protocol_downgrade_testable,
            "mtls_required": self.mtls_required,
            "findings": [f.to_dict() for f in self.findings],
        }


@dataclass
class CertIdentityResult:
    """The consolidated output of a certificates_identity run — parallels
    domain_dns/models.py's DnsReconResult."""

    target: str
    domain: str
    run_id: str
    generated_at: str
    profile: CertificateProfile
    techniques_run: List[str] = field(default_factory=list)
    techniques_failed: Dict[str, str] = field(default_factory=dict)
    errors: List[str] = field(default_factory=list)
    query_count: int = 0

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
            "query_count": self.query_count,
        }

    @property
    def all_findings(self) -> List[Dict[str, Any]]:
        return [f.to_dict() for f in self.profile.findings]

    @property
    def hostnames_found(self) -> List[str]:
        names = set()
        for rec in self.profile.ct_records:
            if rec.common_name:
                names.add(rec.common_name)
            names.update(rec.sans)
        if self.profile.live_cert:
            names.update(self.profile.live_cert.sans)
        return sorted(names)
