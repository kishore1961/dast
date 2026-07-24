## metadata_map.py — technique #3: cloud metadata reachability
#
# Pure static lookup, zero new requests: for each distinct cloud provider bucket_enum/
# bucket_perms actually CONFIRMED (resolved=True for Azure, or a real access
# classification for S3/GCS — never a bare unconfirmed permutation guess, which exists
# for every provider on every target regardless of real usage and would make this
# technique fire unconditionally), record that provider's well-known instance-metadata
# endpoint (169.254.169.254 variants) as a *reference* — never queried, that would be an
# SSRF probe, out of scope for recon. This is the payoff data a later SSRF finding in the
# agentic exploitation stage correlates against (turning "possible SSRF" into "SSRF that
# reaches AWS/GCP/Azure credentials"). See reconnaissance/tools.md technique 3.

from __future__ import annotations

from typing import Any, Dict, List

from .._patterns import CLOUD_METADATA_ENDPOINTS
from ..context import CloudReconContext
from ..models import MetadataEndpointRef

NAME = "metadata_map"
PASSIVE = True
DEPENDS_ON = ["bucket_enum"]
TOOLS: list = []


def _is_confirmed(bucket) -> bool:
    """Only trust a bucket as real evidence of provider usage when something actually
    confirmed it — an unconfirmed permutation guess (resolved=False, access='unknown')
    exists for every provider on every target and proves nothing on its own."""
    return bucket.resolved or bucket.access != "unknown"


def run(ctx: CloudReconContext) -> Dict[str, Any]:
    buckets = [b for b in ctx.get_buckets() if _is_confirmed(b)]
    refs: List[MetadataEndpointRef] = []
    seen_providers = set()

    for bucket in buckets:
        if bucket.provider in seen_providers or bucket.provider not in CLOUD_METADATA_ENDPOINTS:
            continue
        provider_name, endpoint = CLOUD_METADATA_ENDPOINTS[bucket.provider]
        ref = MetadataEndpointRef(provider=provider_name, endpoint=endpoint, from_bucket=bucket.name)
        ctx.add_metadata_endpoint(ref)
        refs.append(ref)
        seen_providers.add(bucket.provider)

    return {
        "technique": NAME,
        "providers_identified": sorted(seen_providers),
        "metadata_endpoints": [r.to_dict() for r in refs],
    }
