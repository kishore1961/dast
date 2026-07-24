## models.py
#
# Data shapes for content_discovery recon. Follows the same pattern established by the
# four built domains' models.py — its own small dataclasses (not forced into
# reconnaissance/models.py's web_application-shaped HostProfile/ReconResult), reusing
# Finding/Leak as-is since both are already generic. Shapes are chosen to drop straight
# into the asset_inventory.json schema documented in aggregation_correlation/README.md:
# Leak -> leaks[], BucketRef -> cloud_assets[], DiscoveredURL -> urls[].
#
# NOTE: Leak was promoted from this module to reconnaissance/models.py (alongside
# Finding) once cloud_thirdparty/ needed the same shape — same generic-across-domains
# reasoning Finding already had. Re-exported here so existing `from .models import Leak`
# imports in this package's technique modules keep working unchanged.

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional

from ..models import Finding, Leak  # noqa: F401 — Leak re-exported, see note above


def _clean(d: Dict[str, Any]) -> Dict[str, Any]:
    return {k: v for k, v in d.items() if v not in (None, "", [], {})}


@dataclass
class DiscoveredURL:
    """A URL surfaced from a passive source (dork result, Wayback/CDX, archive) — not
    something we crawled ourselves. `source` records which technique found it."""

    url: str
    source: str = ""  # search_dorking | wayback | bucket_discovery | ...
    status: Optional[int] = None  # only set if the URL was actually fetched (active techniques)
    content_type: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return _clean(asdict(self))


@dataclass
class DocMetadata:
    """Metadata stripped from a published document (PDF/Office/image). Leaks usernames,
    software versions, and internal file paths — feeds email_people_osint/ and tech
    fingerprinting."""

    url: str
    author: str = ""
    software: str = ""  # producer/creator/application string
    created: str = ""
    modified: str = ""
    internal_paths: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return _clean(asdict(self))


@dataclass
class BucketRef:
    """A cloud-storage bucket referenced by or guessable from the target. Matches the
    asset_inventory.json `cloud_assets[]` shape; cloud_thirdparty/ later validates
    permissions in depth (this domain only discovers + does a light access check)."""

    name: str
    provider: str = ""  # s3 | gcs | azure_blob
    url: str = ""
    access: str = "unknown"  # unknown | private | listable | public

    def to_dict(self) -> Dict[str, Any]:
        return _clean(asdict(self))


@dataclass
class VcsExposure:
    """An exposed VCS dir / config file confirmed on the target itself (.git/.env/.svn/
    …). A finished, high-priority finding routed straight to the report."""

    url: str
    kind: str = ""  # git | env | svn | ds_store | backup | config
    confirmed: bool = False  # True only when content validated (e.g. .git/HEAD is a real ref)

    def to_dict(self) -> Dict[str, Any]:
        return _clean(asdict(self))


@dataclass
class ContentProfile:
    """Everything content_discovery recon learned about one target domain."""

    domain: str
    urls: List[DiscoveredURL] = field(default_factory=list)
    leaks: List[Leak] = field(default_factory=list)
    doc_metadata: List[DocMetadata] = field(default_factory=list)
    buckets: List[BucketRef] = field(default_factory=list)
    vcs_exposures: List[VcsExposure] = field(default_factory=list)
    dork_queries: List[str] = field(default_factory=list)  # the ready-to-run dorks search_dorking emits
    findings: List[Finding] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "domain": self.domain,
            "urls": [u.to_dict() for u in self.urls],
            "leaks": [l.to_dict() for l in self.leaks],
            "doc_metadata": [d.to_dict() for d in self.doc_metadata],
            "buckets": [b.to_dict() for b in self.buckets],
            "vcs_exposures": [v.to_dict() for v in self.vcs_exposures],
            "dork_queries": self.dork_queries,
            "findings": [f.to_dict() for f in self.findings],
        }


@dataclass
class ContentReconResult:
    """The consolidated output of a content_discovery run — parallels the other
    domains' *ReconResult. Uses request_count (this domain does HTTP), like
    web_application's ReconResult."""

    target: str
    domain: str
    run_id: str
    generated_at: str
    profile: ContentProfile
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
    def all_urls(self) -> List[str]:
        return [u.url for u in self.profile.urls]

    @property
    def all_leaks(self) -> List[Dict[str, Any]]:
        return [l.to_dict() for l in self.profile.leaks]
