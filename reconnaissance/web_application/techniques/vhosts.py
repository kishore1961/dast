## vhosts.py — technique #11: virtual-host enumeration
#
# Fuzzes the Host header against the same IP/target and compares response signatures
# to a baseline (a Host header that almost certainly has no matching vhost) — see
# reconnaissance/tools.md technique 11 and _helpers.response_signature/is_soft_404
# (the same calibration approach content_bruteforce uses for paths, applied to vhosts).
#
# Note: this overrides only the HTTP Host header, not TLS SNI — on HTTPS targets a
# vhost whose cert differs from the primary host may not be reachable this way. Good
# enough for the common same-cert/reverse-proxy case; a real engagement should also
# check via a tool that controls SNI (ffuf's `-H "Host: ..."` has the same limitation).

from __future__ import annotations

import uuid
from typing import Any, Dict, List

from ..._helpers import response_signature
from ..context import WebReconContext

NAME = "vhosts"
PASSIVE = False
DEPENDS_ON = ["http_probe"]
TOOLS = ["ffuf", "gobuster"]

VHOST_PREFIXES = [
    "dev", "staging", "stage", "test", "admin", "internal", "beta", "uat", "api",
    "app", "portal", "secure", "vpn", "mail", "old", "backup", "demo", "preprod",
    "qa", "sandbox", "dashboard", "manage", "intranet",
]


def _python_vhost_fuzz(ctx: WebReconContext) -> List[Dict[str, Any]]:
    base_domain = ctx.host
    baseline_host = f"{uuid.uuid4().hex[:10]}.{base_domain}"
    baseline_resp = ctx.get(ctx.target, headers={"Host": baseline_host})
    if baseline_resp is None:
        return []
    baseline_sig = response_signature(baseline_resp.status_code, baseline_resp.text or "")

    hits = []
    for prefix in VHOST_PREFIXES:
        candidate_host = f"{prefix}.{base_domain}"
        resp = ctx.get(ctx.target, headers={"Host": candidate_host})
        if resp is None:
            continue
        sig = response_signature(resp.status_code, resp.text or "")
        if sig != baseline_sig:
            hits.append({"vhost": candidate_host, "status": resp.status_code, "signature": sig})
    return hits


def run(ctx: WebReconContext) -> Dict[str, Any]:
    result: Dict[str, Any] = {"technique": NAME}
    if not ctx.profile.live:
        result["skipped"] = "host not live"
        return result

    tool = ctx.registry.choose(NAME)
    tool_hits: List[Dict[str, Any]] = []
    if tool == "ffuf":
        from ..._wordlists import materialize_wordlist_file

        vhost_wordlist = materialize_wordlist_file()
        out_path = ctx.registry.temp_output_path()
        tr = ctx.registry.run(
            tool, ["-u", ctx.target, "-H", f"Host: FUZZ.{ctx.host}", "-w", vhost_wordlist,
                   "-mc", "all", "-of", "json", "-o", out_path, "-s"],
            timeout=ctx.http_timeout * 20,
        )
        parsed = ctx.registry.read_and_cleanup_json(out_path)
        if isinstance(parsed, dict):
            for r in parsed.get("results", []):
                tool_hits.append({"vhost": f"{r.get('input', {}).get('FUZZ', '')}.{ctx.host}",
                                   "status": r.get("status"), "length": r.get("length")})

    python_hits = _python_vhost_fuzz(ctx)
    all_hits = tool_hits or python_hits

    ctx.profile.vhosts = [h["vhost"] for h in all_hits]

    result.update({
        "tool_used": tool,
        "vhosts_found": all_hits,
        "vhost_count": len(all_hits),
    })
    return result
