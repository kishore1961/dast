## methods.py — technique #10: HTTP method enumeration
#
# See reconnaissance/tools.md technique 10. Flags RISKY_METHODS (PUT/DELETE/TRACE/
# CONNECT) as findings when the server accepts them.
#
# Calibrated against a bogus, definitely-unsupported method (same signature-comparison
# approach content_bruteforce/vhosts use for soft-404/wildcard-vhost calibration) rather
# than a naive "status not in (405, 501)" check — verified against a real run that many
# servers (this repo's testfire.net Tomcat target included) return 200 for *any* verb on
# a static resource instead of properly rejecting it, which made the naive check flag
# PUT/DELETE/CONNECT/PATCH as "allowed" when nmap's dedicated http-methods script (which
# checks the OPTIONS Allow header) found only GET/HEAD/POST/OPTIONS actually supported.

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from ..._helpers import response_signature
from ...models import Finding
from .._patterns import INTERESTING_METHODS, RISKY_METHODS
from ..context import WebReconContext

NAME = "methods"
PASSIVE = False
DEPENDS_ON = ["http_probe"]
TOOLS = ["nmap", "pd_httpx"]

_BOGUS_METHOD = "FOOBAR"
_NMAP_METHODS_RE = re.compile(r"Supported Methods:\s*(.+)")


def _parse_nmap_methods(stdout: str) -> Optional[List[str]]:
    m = _NMAP_METHODS_RE.search(stdout or "")
    if not m:
        return None
    return [meth.strip().upper() for meth in m.group(1).split() if meth.strip()]


def _python_probe(ctx: WebReconContext) -> Dict[str, int]:
    """Calibrated method probe: a method only counts as 'allowed' if the server's
    response to it differs from its response to a made-up, definitely-invalid method —
    otherwise it's just the server's generic catch-all behavior, not real support."""
    allowed: Dict[str, int] = {}

    options_resp = ctx.request("OPTIONS", "/")
    if options_resp is not None:
        allow_header = options_resp.headers.get("Allow", "")
        for m in re.findall(r"[A-Z]+", allow_header):
            allowed[m] = options_resp.status_code
        if allow_header:
            # An explicit Allow header is authoritative — no need to also brute-probe.
            return allowed

    baseline_resp = ctx.request(_BOGUS_METHOD, "/")
    if baseline_resp is None:
        return allowed
    baseline_sig = response_signature(baseline_resp.status_code, baseline_resp.text or "")

    for method in INTERESTING_METHODS:
        if method in allowed:
            continue
        resp = ctx.request(method, "/")
        if resp is None or resp.status_code in (405, 501):
            continue
        sig = response_signature(resp.status_code, resp.text or "")
        if sig != baseline_sig:
            allowed[method] = resp.status_code
    return allowed


def run(ctx: WebReconContext) -> Dict[str, Any]:
    result: Dict[str, Any] = {"technique": NAME}
    if not ctx.profile.live:
        result["skipped"] = "host not live"
        return result

    tool = ctx.registry.choose(NAME)
    tool_output = None
    nmap_methods: Optional[List[str]] = None
    if tool == "nmap":
        host = urlparse(ctx.target).hostname
        port = urlparse(ctx.target).port or (443 if ctx.target.startswith("https") else 80)
        tr = ctx.registry.run(
            tool, ["--script", "http-methods", "-p", str(port), host],
            timeout=ctx.http_timeout * 15,
        )
        if tr.ok:
            tool_output = tr.stdout
            nmap_methods = _parse_nmap_methods(tr.stdout)

    if nmap_methods is not None:
        allowed = {m: None for m in nmap_methods}
    else:
        allowed = _python_probe(ctx)

    ctx.profile.allowed_methods = sorted(allowed.keys())

    risky_found = [m for m in allowed if m in RISKY_METHODS]
    for m in risky_found:
        ctx.add_finding(Finding(
            technique=NAME, title=f"Potentially dangerous HTTP method allowed: {m}",
            severity="medium", url=ctx.target, evidence=f"{m} -> HTTP {allowed[m]}",
        ))

    result.update({
        "tool_used": tool,
        "tool_output": tool_output,
        "allowed_methods": allowed,
        "risky_methods": risky_found,
    })
    return result
