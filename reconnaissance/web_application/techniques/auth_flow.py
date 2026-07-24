## auth_flow.py — technique #12: auth-flow discovery
#
# Fetches well-known OIDC/OAuth discovery documents and probes common login paths,
# reusing attack_surface/_patterns.py's AUTH_PATTERNS to classify crawled URLs that
# look auth-related. See reconnaissance/tools.md technique 12.

from __future__ import annotations

import re
from typing import Any, Dict, List

from .._patterns import AUTH_PATTERNS, AUTH_WELLKNOWN_PATHS
from ..context import WebReconContext

NAME = "auth_flow"
PASSIVE = False
DEPENDS_ON = ["http_probe"]
TOOLS = ["nuclei"]


def run(ctx: WebReconContext) -> Dict[str, Any]:
    result: Dict[str, Any] = {"technique": NAME}
    if not ctx.profile.live:
        result["skipped"] = "host not live"
        return result

    tool = ctx.registry.choose(NAME)
    tool_output = None
    if tool == "nuclei":
        tr = ctx.registry.run(tool, ["-u", ctx.target, "-tags", "oauth,exposures", "-silent", "-jsonl"],
                               timeout=ctx.http_timeout * 20, parse="json")
        if tr.ok and tr.parsed:
            tool_output = tr.parsed if isinstance(tr.parsed, list) else [tr.parsed]

    discovery_docs: Dict[str, Any] = {}
    login_endpoints: List[Dict[str, Any]] = []
    for path in AUTH_WELLKNOWN_PATHS:
        resp = ctx.get(path)
        if resp is None or resp.status_code != 200:
            continue
        if ".well-known" in path:
            try:
                discovery_docs[path] = resp.json()
            except ValueError:
                discovery_docs[path] = {"raw": resp.text[:1000]}
        else:
            login_endpoints.append({"path": path, "status": resp.status_code, "url": resp.url})

    auth_like_crawled = [
        u for u in ctx.crawled_urls
        if any(re.search(p, u, re.IGNORECASE) for p in AUTH_PATTERNS)
    ]

    all_urls = [e["url"] for e in login_endpoints] + auth_like_crawled
    ctx.record_urls(all_urls, source=NAME)

    result.update({
        "tool_used": tool,
        "tool_output": tool_output,
        "discovery_documents": discovery_docs,
        "login_endpoints": login_endpoints,
        "auth_like_crawled_urls": auth_like_crawled,
        "sso_detected": bool(discovery_docs),
    })
    return result
