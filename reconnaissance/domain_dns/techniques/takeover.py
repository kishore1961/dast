## takeover.py — technique #8: subdomain takeover detection
#
# Depends on subdomain_enum_passive for the subdomain list. Two-stage: (1) CNAME-chain
# resolution matched against TAKEOVER_SIGNATURES' known dangling-service suffixes —
# pure DNS; (2) an optional HTTP verification against the *vulnerable subdomain
# itself* (not a third party) to check for the service's "not claimed" body marker,
# confirming exploitability rather than just flagging a candidate. See
# reconnaissance/tools.md technique 8.

from __future__ import annotations

from typing import Any, Dict, List, Optional

import requests

from ...models import Finding
from .._patterns import TAKEOVER_SIGNATURES
from ..context import DnsReconContext

NAME = "takeover"
PASSIVE = False
DEPENDS_ON = ["subdomain_enum_passive"]
TOOLS = ["subjack", "nuclei"]

HTTP_VERIFY_TIMEOUT = 8


def _match_signature(cname: str) -> Optional[str]:
    cname_lower = cname.rstrip(".").lower()
    for service_name, suffixes, _marker in TAKEOVER_SIGNATURES:
        if any(cname_lower.endswith(suffix) for suffix in suffixes):
            return service_name
    return None


def _marker_for(service_name: str) -> Optional[str]:
    for name, _suffixes, marker in TAKEOVER_SIGNATURES:
        if name == service_name:
            return marker
    return None


def _verify_via_http(ctx: DnsReconContext, subdomain: str, marker: str) -> bool:
    try:
        ctx.record_query()
        resp = requests.get(f"http://{subdomain}/", timeout=HTTP_VERIFY_TIMEOUT, verify=False)
        return marker.lower() in (resp.text or "").lower()
    except requests.RequestException:
        return False


def run(ctx: DnsReconContext) -> Dict[str, Any]:
    subdomain_names = ctx.get_subdomain_names()
    if not subdomain_names:
        return {"technique": NAME, "skipped": "no subdomains from subdomain_enum_passive"}

    tool = ctx.registry.choose(NAME)
    tool_output = None
    if tool == "nuclei":
        tr = ctx.registry.run(tool, ["-u", ctx.target, "-tags", "takeover", "-silent", "-jsonl"],
                               timeout=60, parse="json")
        if tr.ok and tr.parsed:
            tool_output = tr.parsed if isinstance(tr.parsed, list) else [tr.parsed]

    candidates: List[Dict[str, Any]] = []
    for name in subdomain_names:
        cnames = ctx.resolve(name, "CNAME")
        if not cnames:
            continue
        service = _match_signature(cnames[0])
        if not service:
            continue
        marker = _marker_for(service)
        confirmed = _verify_via_http(ctx, name, marker) if marker else False
        candidate = {
            "subdomain": name, "cname": cnames[0], "service": service,
            "confirmed": confirmed,
        }
        candidates.append(candidate)
        ctx.add_finding(Finding(
            technique=NAME,
            title=f"{'Confirmed' if confirmed else 'Possible'} subdomain takeover: {service}",
            severity="high" if confirmed else "medium",
            url=name, evidence=f"CNAME -> {cnames[0]}",
        ))

    return {
        "technique": NAME,
        "tool_used": tool,
        "tool_output": tool_output,
        "subdomains_checked": len(subdomain_names),
        "candidates": candidates,
        "candidate_count": len(candidates),
    }
