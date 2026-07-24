## models.py
#
# Data shapes for cloud_thirdparty recon. Own small dataclasses (not forced into
# reconnaissance/models.py's web_application-shaped HostProfile/ReconResult), reusing
# Finding and Leak as-is since both are already generic — same reuse content_discovery
# established for Leak (no need for a second Leak-shaped class here).

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional

from ..models import Finding, Leak


def _clean(d: Dict[str, Any]) -> Dict[str, Any]:
    return {k: v for k, v in d.items() if v not in (None, "", [], {})}


@dataclass
class CloudBucket:
    """A cloud-storage bucket candidate. `source` tracks trust level — 'reference'
    (literally found linked in the target's own pages/JS) vs 'permutation' (guessed by
    affixing the domain label) — bucket_perms.py only access-tests 'reference' buckets
    by default; see README's Scope & write-testing policy."""

    name: str
    provider: str = ""  # s3 | gcs | azure_blob
    url: str = ""
    source: str = "permutation"  # reference | permutation
    resolved: bool = False
    access: str = "unknown"  # unknown | private | listable | public
    write_tested: bool = False
    write_confirmed: Optional[bool] = None

    def to_dict(self) -> Dict[str, Any]:
        return _clean(asdict(self))


@dataclass
class SaasInstance:
    """A confirmed or candidate SaaS product instance (Jira/Confluence/Jenkins/...)."""

    subdomain: str
    product: str = ""
    url: str = ""
    confirmed: bool = False
    version: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return _clean(asdict(self))


@dataclass
class DevStageHost:
    """A resolved (and, if active, HTTP-confirmed) dev/staging/CI environment host."""

    subdomain: str
    url: str = ""
    confirmed: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return _clean(asdict(self))


@dataclass
class MetadataEndpointRef:
    """A cloud metadata endpoint reference recorded (never queried) for later SSRF
    correlation in the agentic exploitation stage."""

    provider: str
    endpoint: str
    from_bucket: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return _clean(asdict(self))


@dataclass
class CloudThirdPartyProfile:
    """Everything cloud_thirdparty recon learned about one target domain."""

    domain: str
    buckets: List[CloudBucket] = field(default_factory=list)
    saas_instances: List[SaasInstance] = field(default_factory=list)
    devstage_hosts: List[DevStageHost] = field(default_factory=list)
    metadata_endpoints: List[MetadataEndpointRef] = field(default_factory=list)
    leaks: List[Leak] = field(default_factory=list)
    findings: List[Finding] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "domain": self.domain,
            "buckets": [b.to_dict() for b in self.buckets],
            "saas_instances": [s.to_dict() for s in self.saas_instances],
            "devstage_hosts": [d.to_dict() for d in self.devstage_hosts],
            "metadata_endpoints": [m.to_dict() for m in self.metadata_endpoints],
            "leaks": [l.to_dict() for l in self.leaks],
            "findings": [f.to_dict() for f in self.findings],
        }


@dataclass
class CloudReconResult:
    """The consolidated output of a cloud_thirdparty run — parallels the other domains'
    *ReconResult. Uses request_count (this domain does HTTP), like web_application's/
    content_discovery's ReconResult."""

    target: str
    domain: str
    run_id: str
    generated_at: str
    profile: CloudThirdPartyProfile
    techniques_run: List[str] = field(default_factory=list)
    techniques_failed: Dict[str, str] = field(default_factory=dict)
    errors: List[str] = field(default_factory=list)
    request_count: int = 0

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
            "request_count": self.request_count,
        }

    @property
    def all_findings(self) -> List[Dict[str, Any]]:
        return [f.to_dict() for f in self.profile.findings]

    @property
    def exposed_buckets(self) -> List[str]:
        return [b.name for b in self.profile.buckets if b.access in ("listable", "public")]
