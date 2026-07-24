## models.py
#
# Data shapes for domain_dns recon. reconnaissance/models.py's HostProfile/ReconResult
# are shaped for web_application (title, allowed_methods, cookies, etc.) and aren't a
# good fit here — domain_dns's natural shape is a root domain + subdomain tree +
# nameservers + WHOIS, genuinely different. Rather than force-fit or reshape the
# already-shipped, tested web_application dataclasses, this module has its own small
# parallel set following the same structural pattern (to_dict(), techniques_run/failed).
# Finding is reused as-is from reconnaissance/models.py — it's already generic.

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional

from ..models import Finding


def _clean(d: Dict[str, Any]) -> Dict[str, Any]:
    return {k: v for k, v in d.items() if v not in (None, "", [], {})}


@dataclass
class SubdomainRecord:
    name: str
    source: str = ""  # crt.sh | subfinder | bruteforce | permutation | historical
    ips: List[str] = field(default_factory=list)
    cname: str = ""
    resolved: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return _clean(asdict(self))


@dataclass
class DnsRecordSet:
    a: List[str] = field(default_factory=list)
    aaaa: List[str] = field(default_factory=list)
    mx: List[str] = field(default_factory=list)
    ns: List[str] = field(default_factory=list)
    txt: List[str] = field(default_factory=list)
    soa: Optional[str] = None
    cname: Optional[str] = None
    spf: Optional[str] = None
    dmarc: Optional[str] = None
    dkim: List[str] = field(default_factory=list)
    dnssec_signed: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return _clean(asdict(self))


@dataclass
class DomainProfile:
    """Everything domain_dns recon learned about one root domain."""

    domain: str
    records: DnsRecordSet = field(default_factory=DnsRecordSet)
    nameservers: List[str] = field(default_factory=list)
    subdomains: List[SubdomainRecord] = field(default_factory=list)
    whois: Dict[str, Any] = field(default_factory=dict)
    wildcard_detected: bool = False
    zone_transfer_succeeded: List[str] = field(default_factory=list)  # NS names it worked against
    findings: List[Finding] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "domain": self.domain,
            "records": self.records.to_dict(),
            "nameservers": self.nameservers,
            "subdomains": [s.to_dict() for s in self.subdomains],
            "whois": self.whois,
            "wildcard_detected": self.wildcard_detected,
            "zone_transfer_succeeded": self.zone_transfer_succeeded,
            "findings": [f.to_dict() for f in self.findings],
        }


@dataclass
class DnsReconResult:
    """The consolidated output of a domain_dns run — parallels
    reconnaissance/models.py's ReconResult but shaped for one DomainProfile instead of
    a list of web HostProfiles."""

    target: str
    domain: str
    run_id: str
    generated_at: str
    profile: DomainProfile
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
    def subdomain_names(self) -> List[str]:
        return [s.name for s in self.profile.subdomains]
