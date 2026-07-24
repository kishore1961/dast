## waf_detect.py — technique #16: WAF fingerprinting
#
# Primary tool wafw00f (installed in this env, see reconnaissance/tools.md technique
# 16); Python fallback sends a baseline + a mildly malicious probe and matches
# response headers/body against WAF_SIGNATURES, plus a generic "blocked" heuristic
# (403/406 only on the malicious probe) for unnamed WAFs.

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

from ...models import Finding
from .._patterns import WAF_SIGNATURES
from ..context import WebReconContext

NAME = "waf_detect"
PASSIVE = False
DEPENDS_ON = ["http_probe"]
TOOLS = ["wafw00f", "nuclei"]

_WAFW00F_NAME_RE = re.compile(r"behind (?:a )?(?:WAF|IPS|IDS)[^:]*:\s*(.+)", re.IGNORECASE)
_MALICIOUS_PROBE = "/?id=' OR '1'='1' -- -"


def _python_waf_probe(ctx: WebReconContext) -> Optional[Dict[str, Any]]:
    baseline = ctx.get("/")
    probe = ctx.get(_MALICIOUS_PROBE)
    if baseline is None:
        return None

    combined_headers = " ".join(f"{k}:{v}" for k, v in (probe or baseline).headers.items()).lower()
    combined_body = ((probe or baseline).text or "")[:5000].lower()

    for waf_name, markers in WAF_SIGNATURES:
        if any(marker.lower() in combined_headers or marker.lower() in combined_body for marker in markers):
            return {"waf": waf_name, "method": "signature_match"}

    if probe is not None and baseline.status_code != probe.status_code and probe.status_code in (403, 406, 419, 429):
        return {"waf": "unknown (generic block behavior)", "method": "status_diff",
                "baseline_status": baseline.status_code, "probe_status": probe.status_code}
    return None


def run(ctx: WebReconContext) -> Dict[str, Any]:
    result: Dict[str, Any] = {"technique": NAME}
    if not ctx.profile.live:
        result["skipped"] = "host not live"
        return result

    tool = ctx.registry.choose(NAME)
    tool_detection = None
    if tool == "wafw00f":
        tr = ctx.registry.run(tool, [ctx.target, "-a"], timeout=ctx.http_timeout * 15)
        if tr.ok or tr.stdout:
            m = _WAFW00F_NAME_RE.search(tr.stdout or "")
            if m:
                tool_detection = m.group(1).strip()
            result["wafw00f_raw"] = (tr.stdout or "")[:3000]
    elif tool == "nuclei":
        tr = ctx.registry.run(tool, ["-u", ctx.target, "-tags", "waf", "-silent", "-jsonl"],
                               timeout=ctx.http_timeout * 15, parse="json")
        if tr.ok and tr.parsed:
            findings = tr.parsed if isinstance(tr.parsed, list) else [tr.parsed]
            if findings:
                tool_detection = findings[0].get("info", {}).get("name", "detected")
            result["nuclei_findings"] = findings

    fallback_detection = None if tool_detection else _python_waf_probe(ctx)

    waf_name = tool_detection or (fallback_detection or {}).get("waf")
    ctx.profile.waf = waf_name
    if waf_name:
        ctx.add_finding(Finding(
            technique=NAME, title=f"WAF detected: {waf_name}",
            severity="info", url=ctx.target,
            evidence=str(fallback_detection or {"tool": tool}),
        ))

    result.update({
        "tool_used": tool,
        "tool_detection": tool_detection,
        "fallback_detection": fallback_detection,
        "waf_detected": waf_name,
    })
    return result
