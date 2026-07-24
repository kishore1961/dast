## cloud_fingerprint.py — technique #8: cloud-provider fingerprint
#
# Pure analysis of asn_lookup's already-fetched ASN org string against
# _patterns.CLOUD_ORG_PATTERNS — zero new requests, so this is unconditionally passive
# (no gating needed, unlike cdn_waf_detect's optional header probe). When a provider is
# identified, records the well-known cloud metadata endpoint for it (never queries it —
# that's an SSRF-adjacent probe out of scope for recon) so a later SSRF finding in the
# agentic exploitation stage can be correlated against a real, reachable target — see
# cloud_thirdparty/README.md's "Cloud metadata reachability" technique, which this
# feeds. See reconnaissance/tools.md technique 8.

from __future__ import annotations

from typing import Any, Dict, Optional

from ...models import Finding
from .._patterns import CLOUD_METADATA_ENDPOINTS, CLOUD_ORG_PATTERNS
from ..context import NetworkReconContext

NAME = "cloud_fingerprint"
PASSIVE = True
DEPENDS_ON = ["asn_lookup"]
TOOLS = ["cdncheck"]


def _match_asn_cloud(ctx: NetworkReconContext) -> Optional[str]:
    org = ctx.profile.asn_org or ""
    for pattern, provider in CLOUD_ORG_PATTERNS:
        if pattern.search(org):
            return provider
    return None


def _via_cdncheck(ctx: NetworkReconContext, ip: str) -> Optional[str]:
    tr = ctx.registry.run("cdncheck", ["-cloud", "-i", ip, "-resp", "-jsonl", "-silent"], timeout=30, parse="json")
    ctx.record_probe()
    if not tr.ok or not tr.parsed:
        return None
    entries = tr.parsed if isinstance(tr.parsed, list) else [tr.parsed]
    for entry in entries:
        if isinstance(entry, dict):
            provider = entry.get("cloud_name") or entry.get("cloud")
            if isinstance(provider, str):
                return provider
    return None


def run(ctx: NetworkReconContext) -> Dict[str, Any]:
    ips = ctx.scoped_ips()
    ip = ips[0] if ips else ctx.target

    tool = ctx.registry.choose(NAME)
    tool_provider = _via_cdncheck(ctx, ip) if tool == "cdncheck" else None
    asn_provider = _match_asn_cloud(ctx)

    provider = tool_provider or asn_provider
    ctx.profile.cloud_provider = provider or ""

    metadata_endpoint = CLOUD_METADATA_ENDPOINTS.get(provider) if provider else None
    if provider:
        ctx.add_finding(Finding(
            technique=NAME, title=f"Cloud provider identified: {provider}", severity="info",
            url=ctx.target, evidence=f"asn_org={ctx.profile.asn_org!r}",
            detail={"metadata_endpoint": metadata_endpoint} if metadata_endpoint else {},
        ))

    return {
        "technique": NAME,
        "tool_used": tool,
        "ip": ip,
        "asn_match": asn_provider,
        "cloud_provider": provider,
        "metadata_endpoint_reference": metadata_endpoint,
    }
