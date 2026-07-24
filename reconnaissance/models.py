## models.py
#
# Shared data shapes produced by recon techniques. Kept intentionally light
# (dataclasses with .to_dict(), not pydantic) to match the rest of the repo's JSON-first
# style (attack_surface/, zap/ all pass plain dicts/lists around). These are the pieces
# that will eventually compose into the asset_inventory.json schema documented in
# reconnaissance/aggregation_correlation/README.md.

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional


def _clean(d: Dict[str, Any]) -> Dict[str, Any]:
    return {k: v for k, v in d.items() if v not in (None, "", [], {})}


@dataclass
class Finding:
    """A single reportable observation from any technique (WAF present, dangerous
    method allowed, stack trace leaked, weak cookie flags, etc.)."""

    technique: str
    title: str
    severity: str = "info"  # info | low | medium | high
    url: str = ""
    evidence: str = ""
    detail: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return _clean(asdict(self))


@dataclass
class Leak:
    """A leaked secret/credential/sensitive artifact — found off-target (public repo,
    paste, JS bundle) or on the target's own delivered assets. Generic across domains
    (content_discovery, cloud_thirdparty); matches the asset_inventory.json `leaks[]`
    shape documented in aggregation_correlation/README.md."""

    type: str  # api_key | aws_key | github_token | password | private_key | ...
    source: str = ""  # github | pastebin | wayback | target_js | ...
    ref: str = ""  # URL / repo / paste id where it was found
    evidence: str = ""  # a redacted snippet, never the full secret
    severity: str = "high"

    def to_dict(self) -> Dict[str, Any]:
        return _clean(asdict(self))


@dataclass
class TechFinding:
    name: str
    category: str = ""  # framework | server | database | cms | js_library | waf | other
    version: str = ""
    confidence: float = 0.5
    source: str = ""  # header | body | favicon | cookie | js

    def to_dict(self) -> Dict[str, Any]:
        return _clean(asdict(self))


@dataclass
class Param:
    name: str
    location: str = "query"  # query | body | header | cookie
    source: str = ""  # form | js | crawl | brute
    sample_value: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return _clean(asdict(self))


@dataclass
class Endpoint:
    url: str
    method: str = "GET"
    status: Optional[int] = None
    content_type: str = ""
    length: Optional[int] = None
    source: str = ""  # crawler | bruteforce | js | wellknown | api_discovery
    params: List[Param] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        d = _clean(asdict(self))
        if self.params:
            d["params"] = [p.to_dict() for p in self.params]
        return d


@dataclass
class HostProfile:
    """One live web host and everything web_application recon learned about it."""

    host: str
    live: bool = False
    status: Optional[int] = None
    title: str = ""
    server_header: str = ""
    tech: List[TechFinding] = field(default_factory=list)
    endpoints: List[Endpoint] = field(default_factory=list)
    cookies: List[Dict[str, Any]] = field(default_factory=list)
    allowed_methods: List[str] = field(default_factory=list)
    vhosts: List[str] = field(default_factory=list)
    waf: Optional[str] = None
    findings: List[Finding] = field(default_factory=list)
    screenshot_path: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "host": self.host,
            "live": self.live,
            "status": self.status,
            "title": self.title,
            "server_header": self.server_header,
            "tech": [t.to_dict() for t in self.tech],
            "endpoints": [e.to_dict() for e in self.endpoints],
            "cookies": self.cookies,
            "allowed_methods": self.allowed_methods,
            "vhosts": self.vhosts,
            "waf": self.waf,
            "findings": [f.to_dict() for f in self.findings],
            "screenshot_path": self.screenshot_path,
        }


@dataclass
class ReconResult:
    """The consolidated output of a recon domain run (e.g. web_application)."""

    target: str
    domain: str
    run_id: str
    generated_at: str
    hosts: List[HostProfile] = field(default_factory=list)
    techniques_run: List[str] = field(default_factory=list)
    techniques_failed: Dict[str, str] = field(default_factory=dict)
    errors: List[str] = field(default_factory=list)
    # Requests actually sent to the target (see WebReconContext.request_count). A real
    # dataclass field — not bolted on after construction — matching how domain_dns's
    # DnsReconResult/certificates_identity's CertIdentityResult declare their own
    # query_count field, found during a cross-domain coherence pass.
    request_count: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "target": self.target,
            "domain": self.domain,
            "run_id": self.run_id,
            "generated_at": self.generated_at,
            "hosts": [h.to_dict() for h in self.hosts],
            "techniques_run": self.techniques_run,
            "techniques_failed": self.techniques_failed,
            "errors": self.errors,
            "request_count": self.request_count,
        }

    # Convenience aggregate views used by _storage / reporting.
    @property
    def urls(self) -> List[str]:
        return [e.url for h in self.hosts for e in h.endpoints]

    @property
    def all_findings(self) -> List[Dict[str, Any]]:
        return [f.to_dict() for h in self.hosts for f in h.findings]
