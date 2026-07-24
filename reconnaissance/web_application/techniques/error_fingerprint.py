## error_fingerprint.py — technique #13: error / stack-trace fingerprinting
#
# Sends a handful of malformed requests designed to trigger framework error pages, then
# matches the response body against ERROR_SIGNATURES. See reconnaissance/tools.md
# technique 13.

from __future__ import annotations

import re
import uuid
from typing import Any, Dict, List

from ...models import Finding
from .._patterns import ERROR_SIGNATURES
from ..context import WebReconContext

NAME = "error_fingerprint"
PASSIVE = False
DEPENDS_ON = ["http_probe"]
TOOLS = ["nuclei"]

_MALFORMED_PROBES = [
    ("/%00", "GET"),
    ("/'", "GET"),
    ("/<script>", "GET"),
    ("/..%2f..%2f..%2fetc%2fpasswd", "GET"),
    ("/?debug=true&" + uuid.uuid4().hex + "=" + ("A" * 2000), "GET"),
]


def _match_signatures(text: str) -> List[Dict[str, str]]:
    hits = []
    for framework, pattern in ERROR_SIGNATURES:
        m = re.search(pattern, text, re.IGNORECASE)
        if m:
            hits.append({"framework": framework, "evidence": m.group(0)[:300]})
    return hits


def run(ctx: WebReconContext) -> Dict[str, Any]:
    result: Dict[str, Any] = {"technique": NAME}
    if not ctx.profile.live:
        result["skipped"] = "host not live"
        return result

    tool = ctx.registry.choose(NAME)
    tool_output = None
    if tool == "nuclei":
        tr = ctx.registry.run(tool, ["-u", ctx.target, "-tags", "exposures,misconfig", "-silent", "-jsonl"],
                               timeout=ctx.http_timeout * 20, parse="json")
        if tr.ok and tr.parsed:
            tool_output = tr.parsed if isinstance(tr.parsed, list) else [tr.parsed]

    all_signature_hits: List[Dict[str, Any]] = []
    for path, method in _MALFORMED_PROBES:
        resp = ctx.request(method, path)
        if resp is None:
            continue
        hits = _match_signatures(resp.text or "")
        for hit in hits:
            hit["probe_path"] = path
            hit["status"] = resp.status_code
            all_signature_hits.append(hit)
            ctx.add_finding(Finding(
                technique=NAME, title=f"{hit['framework']} error/stack trace disclosed",
                severity="medium", url=resp.url, evidence=hit["evidence"],
            ))

    result.update({
        "tool_used": tool,
        "tool_output": tool_output,
        "signature_hits": all_signature_hits,
        "hit_count": len(all_signature_hits),
    })
    return result
