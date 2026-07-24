## cicd_devstage.py — technique #5: CI/CD & dev/staging exposure
#
# Same DNS-probe-then-gated-HTTP-confirm mechanic as saas_exposure.py, sharing the
# ctx.probe_subdomain_candidates() context helper (shared plumbing, not a merged
# technique — different purpose/severity per the README's two separate rows). Unlike
# saas_exposure, there's no fixed product to fingerprint here: a dev/staging host could
# run anything, so "confirmed" just means it resolved AND responded to HTTP (excluding
# outright connection failures) — the finding is "a non-prod environment exists and is
# reachable," not "it's misconfigured." Non-prod environments are typically weaker and
# often leak prod secrets/config. See reconnaissance/tools.md technique 5.

from __future__ import annotations

from typing import Any, Dict, List, Optional

from ...models import Finding
from .._patterns import DEVSTAGE_SUBDOMAIN_LABELS
from ..context import CloudReconContext
from ..models import DevStageHost

NAME = "cicd_devstage"
PASSIVE = True
DEPENDS_ON: list = []
TOOLS = ["nuclei"]


def _via_nuclei(ctx: CloudReconContext) -> Optional[List[Dict[str, Any]]]:
    tr = ctx.registry.run(
        "nuclei", ["-u", f"https://{ctx.domain}", "-tags", "exposure,devops", "-silent", "-jsonl", "-timeout", "5"],
        timeout=60, parse="json",
    )
    ctx.record_request()
    if not tr.ok or not tr.parsed:
        return None
    return tr.parsed if isinstance(tr.parsed, list) else [tr.parsed]


def run(ctx: CloudReconContext) -> Dict[str, Any]:
    tool = ctx.registry.choose(NAME)
    nuclei_hits = _via_nuclei(ctx) if tool == "nuclei" else None

    probe_results = ctx.probe_subdomain_candidates(DEVSTAGE_SUBDOMAIN_LABELS)
    hosts: List[DevStageHost] = []
    for entry in probe_results:
        if not entry["resolved"]:
            continue
        confirmed = entry["status"] is not None and 100 <= entry["status"] < 500
        host = DevStageHost(subdomain=entry["subdomain"], url=entry["url"], confirmed=confirmed)
        ctx.add_devstage_host(host)
        hosts.append(host)
        if confirmed:
            ctx.add_finding(Finding(
                technique=NAME, title=f"Non-prod environment reachable: {entry['subdomain']}",
                severity="low", url=entry["url"],
                detail={"note": "non-prod environments are typically weaker and may leak prod secrets/config"},
            ))

    return {
        "technique": NAME,
        "tool_used": "nuclei" if nuclei_hits else None,
        "nuclei_hits": nuclei_hits or [],
        "candidates_probed": len(probe_results),
        "resolved": sum(1 for e in probe_results if e["resolved"]),
        "hosts": [h.to_dict() for h in hosts],
    }
