## saas_exposure.py — technique #4: SaaS misconfiguration / exposure
#
# PASSIVE=True: the subdomain existence check is DNS-mediated (passive, same convention
# domain_dns's own record-enum techniques rely on). The HTTP confirmation step — GET the
# resolved host and match SAAS_SIGNATURE_MARKERS — is the one genuinely active extra,
# internally skipped under ctx.only_passive via ctx.probe_subdomain_candidates() (same
# gating shape network_infrastructure/cdn_waf_detect.py established). A misconfigured
# SaaS instance can leak tickets, code, and build secrets. See reconnaissance/tools.md
# technique 4.

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

from ...models import Finding
from .._patterns import SAAS_SIGNATURE_MARKERS, SAAS_SUBDOMAIN_LABELS
from ..context import CloudReconContext
from ..models import SaasInstance

NAME = "saas_exposure"
PASSIVE = True
DEPENDS_ON: list = []
TOOLS = ["nuclei"]


def _via_nuclei(ctx: CloudReconContext) -> Optional[List[Dict[str, Any]]]:
    tags = "jira,confluence,jenkins,gitlab,exposure"
    tr = ctx.registry.run(
        "nuclei", ["-u", f"https://{ctx.domain}", "-tags", tags, "-silent", "-jsonl", "-timeout", "5"],
        timeout=60, parse="json",
    )
    ctx.record_request()
    if not tr.ok or not tr.parsed:
        return None
    return tr.parsed if isinstance(tr.parsed, list) else [tr.parsed]


def match_signature(label: str, body: str, headers: Dict[str, str]) -> bool:
    combined = (body or "") + " " + " ".join(f"{k}:{v}" for k, v in (headers or {}).items())
    for marker in SAAS_SIGNATURE_MARKERS.get(label, []):
        if re.search(marker, combined, re.IGNORECASE):
            return True
    return False


def run(ctx: CloudReconContext) -> Dict[str, Any]:
    tool = ctx.registry.choose(NAME)
    nuclei_hits = _via_nuclei(ctx) if tool == "nuclei" else None

    probe_results = ctx.probe_subdomain_candidates(SAAS_SUBDOMAIN_LABELS)
    instances: List[SaasInstance] = []
    for entry in probe_results:
        if not entry["resolved"]:
            continue
        confirmed = entry["status"] is not None and match_signature(entry["label"], entry.get("body", ""), entry.get("headers", {}))
        instance = SaasInstance(
            subdomain=entry["subdomain"], product=entry["label"], url=entry["url"], confirmed=confirmed,
        )
        ctx.add_saas_instance(instance)
        instances.append(instance)
        if confirmed:
            ctx.add_finding(Finding(
                technique=NAME, title=f"Exposed SaaS instance: {entry['label']} at {entry['subdomain']}",
                severity="medium", url=entry["url"],
            ))

    return {
        "technique": NAME,
        "tool_used": "nuclei" if nuclei_hits else None,
        "nuclei_hits": nuclei_hits or [],
        "candidates_probed": len(probe_results),
        "resolved": sum(1 for e in probe_results if e["resolved"]),
        "instances": [i.to_dict() for i in instances],
    }
