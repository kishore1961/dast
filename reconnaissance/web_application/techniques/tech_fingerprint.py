## tech_fingerprint.py — technique #2: tech-stack fingerprint
#
# Reuses attack_surface/_patterns.py's TECH_PATTERNS (imported via ._patterns) rather
# than re-authoring signature tables. Adds a favicon mmh3 hash (Shodan-style asset
# fingerprint) as the one genuinely new signal this technique contributes. See
# reconnaissance/tools.md section 4, technique 2, for the tool chain.

from __future__ import annotations

import base64
import re
from typing import Any, Dict, List
from urllib.parse import urljoin

from ...models import TechFinding
from .._patterns import TECH_PATTERNS
from ..context import WebReconContext

NAME = "tech_fingerprint"
# Passive when it stays within http_probe's already-fetched homepage (pattern matching
# only, no new requests). The favicon fetch AND every external tool in TOOLS (they each
# independently hit the target, outside ctx's request_count tracking) are genuine extra
# requests — both are gated behind `not ctx.only_passive` in run() below so this
# technique sends zero additional traffic in passive mode.
PASSIVE = True
DEPENDS_ON = ["http_probe"]
TOOLS = ["webanalyze", "whatweb", "nuclei"]

try:
    import mmh3
except ImportError:  # pragma: no cover - exercised when the optional dep isn't installed
    mmh3 = None


def _match_patterns(haystack: str) -> List[TechFinding]:
    found: List[TechFinding] = []
    for category, techs in TECH_PATTERNS.items():
        for tech_name, patterns in techs.items():
            for pattern in patterns:
                if re.search(pattern, haystack, re.IGNORECASE):
                    found.append(TechFinding(name=tech_name, category=category, source="body_or_header"))
                    break
    return found


def _favicon_hash(ctx: WebReconContext) -> Dict[str, Any]:
    if not ctx.profile.live:
        return {}
    favicon_url = urljoin(ctx.homepage_url or ctx.target, "/favicon.ico")
    resp = ctx.get(favicon_url)
    if resp is None or resp.status_code != 200 or not resp.content:
        return {}
    info: Dict[str, Any] = {"favicon_url": favicon_url, "favicon_size": len(resp.content)}
    if mmh3 is not None:
        b64 = base64.encodebytes(resp.content)
        info["favicon_mmh3"] = mmh3.hash(b64)
    return info


def run(ctx: WebReconContext) -> Dict[str, Any]:
    result: Dict[str, Any] = {"technique": NAME}
    if not ctx.profile.live:
        result["skipped"] = "host not live (http_probe failed)"
        return result

    tool = None
    tool_findings: List[Dict[str, Any]] = []
    if not ctx.only_passive:
        tool = ctx.registry.choose(NAME)
        if tool == "webanalyze":
            tr = ctx.registry.run(tool, ["-host", ctx.target, "-silent"], parse="json")
            if tr.ok and tr.parsed:
                tool_findings = tr.parsed if isinstance(tr.parsed, list) else [tr.parsed]
        elif tool == "whatweb":
            tr = ctx.registry.run(tool, [ctx.target, "--log-json=-"], parse="json")
            if tr.ok and tr.parsed:
                tool_findings = tr.parsed if isinstance(tr.parsed, list) else [tr.parsed]
        elif tool == "nuclei":
            tr = ctx.registry.run(tool, ["-u", ctx.target, "-tags", "tech", "-silent", "-jsonl"], parse="json")
            if tr.ok and tr.parsed:
                tool_findings = tr.parsed if isinstance(tr.parsed, list) else [tr.parsed]

    haystack = "\n".join([
        ctx.homepage_html or "",
        "\n".join(f"{k}: {v}" for k, v in (ctx.homepage_headers or {}).items()),
    ])
    pattern_findings = _match_patterns(haystack)

    # Header-derived direct signals (Server / X-Powered-By) as high-confidence findings.
    server = ctx.homepage_headers.get("Server", "")
    powered_by = ctx.homepage_headers.get("X-Powered-By", "")
    if server:
        pattern_findings.append(TechFinding(name=server, category="server", source="header", confidence=0.9))
    if powered_by:
        pattern_findings.append(TechFinding(name=powered_by, category="framework", source="header", confidence=0.9))

    for tf in pattern_findings:
        ctx.add_tech(tf)

    favicon_info = _favicon_hash(ctx) if not ctx.only_passive else {}

    result.update({
        "tool_used": tool,
        "tool_findings": tool_findings,
        "pattern_findings": [t.to_dict() for t in pattern_findings],
        "favicon": favicon_info,
    })
    return result
