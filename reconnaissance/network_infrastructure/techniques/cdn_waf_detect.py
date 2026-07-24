## cdn_waf_detect.py — technique #7: CDN / WAF / LB detection
#
# Tagged PASSIVE=True for the same reason web_application/tech_fingerprint is under
# --only-passive: the ASN/org-string half of this technique is pure analysis of data
# asn_lookup already fetched (zero new requests), so it always runs. The one optional
# HTTP HEAD probe for CDN-revealing response headers (cf-ray, x-amz-cf-id, ...) is
# skipped entirely under ctx.only_passive — it's the one genuinely *additional* request
# this technique can make. See reconnaissance/tools.md technique 7.

from __future__ import annotations

import re
from typing import Any, Dict, Optional

import requests

from ..._config import RECON_HTTP_TIMEOUT, RECON_USER_AGENT, log
from ...models import Finding
from .._patterns import CDN_ASN_SIGNATURES, CDN_HEADER_MARKERS, CDN_ORG_NAME_MARKERS
from ..context import NetworkReconContext

NAME = "cdn_waf_detect"
PASSIVE = True
DEPENDS_ON = ["asn_lookup"]
TOOLS = ["cdncheck", "wafw00f"]

_WAFW00F_NAME_RE = re.compile(r"behind (?:a )?(?:WAF|IPS|IDS)[^:]*:\s*(.+)", re.IGNORECASE)


def _match_asn_cdn(ctx: NetworkReconContext) -> Optional[str]:
    if ctx.profile.asn and ctx.profile.asn in CDN_ASN_SIGNATURES:
        return CDN_ASN_SIGNATURES[ctx.profile.asn]
    org_lower = (ctx.profile.asn_org or "").lower()
    for marker, name in CDN_ORG_NAME_MARKERS.items():
        if marker in org_lower:
            return name
    return None


def _via_cdncheck(ctx: NetworkReconContext, ip: str) -> Dict[str, Optional[str]]:
    tr = ctx.registry.run("cdncheck", ["-cdn", "-waf", "-i", ip, "-resp", "-jsonl", "-silent"], timeout=30, parse="json")
    ctx.record_probe()
    cdn = waf = None
    if tr.ok and tr.parsed:
        entries = tr.parsed if isinstance(tr.parsed, list) else [tr.parsed]
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            cdn = cdn or entry.get("cdn_name") or entry.get("cdn") or (entry.get("cdn") is True and "cdn")
            waf = waf or entry.get("waf_name") or entry.get("waf")
    return {"cdn": cdn if isinstance(cdn, str) else None, "waf": waf if isinstance(waf, str) else None}


def _via_wafw00f(ctx: NetworkReconContext) -> Optional[str]:
    tr = ctx.registry.run("wafw00f", [ctx.target, "-a"], timeout=RECON_HTTP_TIMEOUT * 15)
    ctx.record_probe()
    if not tr.ok and not tr.stdout:
        return None
    m = _WAFW00F_NAME_RE.search(tr.stdout or "")
    return m.group(1).strip() if m else None


def _header_probe(ctx: NetworkReconContext) -> Optional[str]:
    try:
        ctx.record_probe()
        resp = requests.head(
            f"http://{ctx.target}/", timeout=RECON_HTTP_TIMEOUT,
            headers={"User-Agent": RECON_USER_AGENT}, allow_redirects=True,
        )
    except requests.RequestException as e:
        log.debug(f"  CDN header probe failed: {e}")
        return None
    lowered = {k.lower(): v for k, v in resp.headers.items()}
    for header, name in CDN_HEADER_MARKERS.items():
        if header in lowered:
            return name
    return None


def run(ctx: NetworkReconContext) -> Dict[str, Any]:
    ips = ctx.scoped_ips()
    ip = ips[0] if ips else ctx.target

    asn_cdn = _match_asn_cdn(ctx)

    tool = ctx.registry.choose(NAME)
    tool_cdn = tool_waf = None
    if tool == "cdncheck":
        found = _via_cdncheck(ctx, ip)
        tool_cdn, tool_waf = found["cdn"], found["waf"]
    elif tool == "wafw00f":
        tool_waf = _via_wafw00f(ctx)

    header_cdn = None
    if not ctx.only_passive:
        header_cdn = _header_probe(ctx)

    cdn = tool_cdn or asn_cdn or header_cdn
    waf = tool_waf

    ctx.profile.cdn = cdn or ""
    if waf:
        ctx.profile.waf = waf

    if cdn:
        ctx.add_finding(Finding(
            technique=NAME, title=f"CDN/edge network detected: {cdn}", severity="info",
            url=ctx.target, evidence=f"asn_org={ctx.profile.asn_org!r}",
            detail={"note": "the scanned IP may be an edge node, not the origin"},
        ))
    if waf:
        ctx.add_finding(Finding(
            technique=NAME, title=f"WAF detected: {waf}", severity="info", url=ctx.target,
        ))

    return {
        "technique": NAME,
        "tool_used": tool,
        "ip": ip,
        "asn_match": asn_cdn,
        "header_match": header_cdn,
        "cdn_detected": cdn,
        "waf_detected": waf,
    }
