## context.py
#
# CloudReconContext: the shared state every cloud_thirdparty technique reads from and
# writes to. Mirrors ContentReconContext's shape (shared HTTP session, request-count
# telemetry, discovered-state accumulators) plus one domain-specific helper both
# saas_exposure.py and cicd_devstage.py call: probe_subdomain_candidates() — DNS-resolve
# a label list against the target's registrable domain (passive), then, if not
# only_passive, GET each resolved host once so the caller can do its own signature
# matching.

from __future__ import annotations

import concurrent.futures
import threading
from typing import Any, Dict, List, Optional, Tuple

import dns.resolver
import requests

from .._config import RECON_DNS_TIMEOUT, RECON_HTTP_TIMEOUT, RECON_USER_AGENT, log
from .._helpers import ScopeGuard
from ..models import Finding, Leak
from ..tools.registry import ToolRegistry, get_registry
from .models import CloudBucket, CloudThirdPartyProfile, DevStageHost, MetadataEndpointRef, SaasInstance


class CloudReconContext:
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
        self.domain = self.target.split("://")[-1].split("/")[0].split(":")[0]
        self.only_passive = only_passive
        self.registry = registry or get_registry()
        self.timeout = timeout

        # Instantiated like every domain, ENFORCED like network_infrastructure's: bucket/
        # SaaS/devstage hosts are frequently NOT the target's own domain (buckets live on
        # amazonaws.com etc.) — ScopeGuard.guard() is checked explicitly before any active
        # touch, see bucket_perms.py's reference-vs-permutation gating.
        self.scope = ScopeGuard([self.domain], extra_allow=extra_scope_allow)

        self._lock = threading.Lock()
        self.request_count = 0

        self.session = requests.Session()
        self.session.headers.update({"User-Agent": RECON_USER_AGENT})

        self.profile = CloudThirdPartyProfile(domain=self.domain)
        self._bucket_index: Dict[str, CloudBucket] = {}
        self._saas_index: Dict[str, SaasInstance] = {}
        self._devstage_index: Dict[str, DevStageHost] = {}

        self.results: Dict[str, Dict[str, Any]] = {}

    # ── request-counted HTTP helper ─────────────────────────────────────────────────
    def get(self, url: str, **kwargs) -> Optional[requests.Response]:
        """Thread-safe request-counted GET. Returns None on any request exception
        (folded into one 'couldn't fetch' outcome, like the other domains' fetch
        helpers)."""
        kwargs.setdefault("timeout", self.timeout)
        with self._lock:
            self.request_count += 1
        try:
            return self.session.get(url, **kwargs)
        except requests.RequestException as e:
            log.debug(f"  GET {url} failed: {e}")
            return None

    def record_request(self) -> None:
        """Thread-safe request-count increment for I/O done outside get()/resolve()
        (e.g. a boto3 call, which does its own HTTP under the hood)."""
        with self._lock:
            self.request_count += 1

    # ── DNS existence helpers (used by bucket_enum.py + the shared subdomain probe) ──
    def resolve_host(self, hostname: str) -> bool:
        """DNS-resolve an arbitrary hostname (passive, third-party-resolver-mediated —
        same convention domain_dns's own record-enum techniques use). True if it
        resolves (dnspython follows CNAME chains automatically), False on NXDOMAIN/
        timeout/any resolution failure."""
        with self._lock:
            self.request_count += 1
        try:
            resolver = dns.resolver.Resolver()
            resolver.timeout = RECON_DNS_TIMEOUT
            resolver.lifetime = RECON_DNS_TIMEOUT
            resolver.resolve(hostname, "A")
            return True
        except Exception:
            return False

    def resolve_label(self, label: str) -> bool:
        """DNS-resolve `<label>.<domain>`. True if it resolves."""
        return self.resolve_host(f"{label}.{self.domain}")

    _SUBDOMAIN_PROBE_CONCURRENCY = 20  # DNS-then-maybe-HTTP per label; parallelized like
    # bucket_enum.py's DNS sweep — sequential resolution of a few dozen labels is fast
    # enough on its own, but running concurrently with the HTTP confirmation step too
    # keeps this consistent and fast regardless of label-list size.

    def _probe_one_candidate(self, label: str) -> Dict[str, Any]:
        subdomain = f"{label}.{self.domain}"
        resolved = self.resolve_label(label)
        entry: Dict[str, Any] = {
            "label": label, "subdomain": subdomain, "url": f"https://{subdomain}/",
            "resolved": resolved, "status": None, "body": "", "headers": {},
        }
        if resolved and not self.only_passive:
            resp = self.get(entry["url"], allow_redirects=True)
            if resp is not None:
                entry["status"] = resp.status_code
                entry["body"] = (resp.text or "")[:8000]
                entry["headers"] = dict(resp.headers)
        return entry

    def probe_subdomain_candidates(self, labels: List[str]) -> List[Dict[str, Any]]:
        """For each label: DNS-resolve `<label>.<domain>` (always, passive). For the ones
        that resolve, when not self.only_passive, GET the host once and include the
        response so the caller does its own signature matching. Returns a list of
        {"label", "subdomain", "url", "resolved", "status", "body", "headers"} dicts —
        status/body/headers stay at their empty defaults when not fetched (either
        unresolved, or --only-passive). Runs concurrently, not one label at a time."""
        with concurrent.futures.ThreadPoolExecutor(max_workers=self._SUBDOMAIN_PROBE_CONCURRENCY) as pool:
            return list(pool.map(self._probe_one_candidate, labels))

    # ── shared-state accumulators (merge-not-duplicate, like NetworkReconContext.add_port) ──
    def add_bucket(self, bucket: CloudBucket) -> CloudBucket:
        with self._lock:
            existing = self._bucket_index.get(bucket.name)
            if existing is None:
                self._bucket_index[bucket.name] = bucket
                self.profile.buckets.append(bucket)
                return bucket
            # 'reference' source always wins over 'permutation' if both find the same name.
            if bucket.source == "reference":
                existing.source = "reference"
            if bucket.resolved:
                existing.resolved = True
            if bucket.access != "unknown":
                existing.access = bucket.access
            return existing

    def get_buckets(self) -> List[CloudBucket]:
        with self._lock:
            return list(self.profile.buckets)

    def add_saas_instance(self, instance: SaasInstance) -> None:
        with self._lock:
            if instance.subdomain not in self._saas_index:
                self._saas_index[instance.subdomain] = instance
                self.profile.saas_instances.append(instance)

    def add_devstage_host(self, host: DevStageHost) -> None:
        with self._lock:
            if host.subdomain not in self._devstage_index:
                self._devstage_index[host.subdomain] = host
                self.profile.devstage_hosts.append(host)

    def add_metadata_endpoint(self, ref: MetadataEndpointRef) -> None:
        with self._lock:
            self.profile.metadata_endpoints.append(ref)

    def add_leak(self, leak: Leak) -> None:
        with self._lock:
            self.profile.leaks.append(leak)

    def add_finding(self, finding: Finding) -> None:
        with self._lock:
            self.profile.findings.append(finding)

    def set_result(self, technique: str, data: Dict[str, Any]) -> None:
        with self._lock:
            self.results[technique] = data
