## cms_enum.py — technique #14: CMS-specific enumeration
#
# Depends on tech_fingerprint (checks ctx.tech_names first to avoid wasting requests on
# CMSes that are clearly not in play) but always does a lightweight marker-path probe
# for all known CMS types too, since fingerprinting can miss things. See
# reconnaissance/tools.md technique 14.

from __future__ import annotations

import re
from typing import Any, Dict, List

from .._patterns import CMS_MARKERS
from ..context import WebReconContext

NAME = "cms_enum"
PASSIVE = False
DEPENDS_ON = ["tech_fingerprint"]
TOOLS = ["wpscan", "droopescan", "nuclei"]


def _probe_cms(ctx: WebReconContext, cms_name: str, spec: Dict[str, Any]) -> Dict[str, Any] | None:
    marker_hits = []
    for path in spec["paths"]:
        resp = ctx.get(path)
        if resp is not None and resp.status_code in (200, 301, 302, 403):
            marker_hits.append({"path": path, "status": resp.status_code})
    if not marker_hits:
        return None

    version = None
    for vfile in spec.get("version_files", []):
        resp = ctx.get(vfile)
        if resp is None or resp.status_code != 200:
            continue
        m = re.search(spec["version_regex"], resp.text or "")
        if m:
            version = m.group(1)
            break

    return {"cms": cms_name, "markers": marker_hits, "version": version}


def run(ctx: WebReconContext) -> Dict[str, Any]:
    result: Dict[str, Any] = {"technique": NAME}
    if not ctx.profile.live:
        result["skipped"] = "host not live"
        return result

    tool = ctx.registry.choose(NAME)
    tool_output = None
    detections: List[Dict[str, Any]] = []

    likely_wordpress = "wordpress" in ctx.tech_names
    if tool == "wpscan" and likely_wordpress:
        tr = ctx.registry.run(tool, ["--url", ctx.target, "--no-banner", "-f", "json"],
                               timeout=ctx.http_timeout * 30, parse="json")
        if tr.ok and tr.parsed:
            tool_output = tr.parsed
    elif tool == "nuclei":
        tr = ctx.registry.run(tool, ["-u", ctx.target, "-tags", "cms", "-silent", "-jsonl"],
                               timeout=ctx.http_timeout * 20, parse="json")
        if tr.ok and tr.parsed:
            tool_output = tr.parsed if isinstance(tr.parsed, list) else [tr.parsed]

    for cms_name, spec in CMS_MARKERS.items():
        detection = _probe_cms(ctx, cms_name, spec)
        if detection:
            detections.append(detection)

    result.update({
        "tool_used": tool,
        "tool_output": tool_output,
        "detections": detections,
        "cms_detected": [d["cms"] for d in detections],
    })
    return result
