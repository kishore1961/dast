## param_discovery.py — technique #6: hidden parameter discovery
#
# Depends on crawler (forms + query-string URLs). See reconnaissance/tools.md
# technique 6. The Python fallback mines names from what crawler already saw, then
# does a small reflection probe for a short list of commonly-hidden param names —
# deliberately not a full arjun-style brute-force to stay polite by default.

from __future__ import annotations

import uuid
from typing import Any, Dict, List
from urllib.parse import parse_qs, urlparse

from ...models import Param
from ..context import WebReconContext

NAME = "param_discovery"
PASSIVE = False
DEPENDS_ON = ["crawler"]
TOOLS = ["arjun", "x8", "paramspider"]

COMMON_HIDDEN_PARAMS = [
    "id", "page", "search", "q", "query", "redirect", "url", "next", "return",
    "debug", "test", "admin", "token", "key", "file", "path", "lang", "action",
    "cmd", "callback", "ref", "source", "view", "sort", "filter", "format",
]


def _params_from_forms(ctx: WebReconContext) -> List[Param]:
    params = []
    for form in ctx.forms:
        location = "body" if form.get("method") == "POST" else "query"
        for name in form.get("inputs", []):
            params.append(Param(name=name, location=location, source="form"))
    return params


def _params_from_urls(ctx: WebReconContext) -> List[Param]:
    params = []
    for url in ctx.crawled_urls:
        qs = parse_qs(urlparse(url).query)
        for name, values in qs.items():
            params.append(Param(name=name, location="query", source="crawl",
                                 sample_value=(values[0] if values else "")))
    return params


def _reflection_probe(ctx: WebReconContext, known_names: set) -> List[Param]:
    found: List[Param] = []
    base = ctx.homepage_url or ctx.target
    for name in COMMON_HIDDEN_PARAMS:
        if name in known_names:
            continue
        canary = uuid.uuid4().hex[:10]
        resp = ctx.get(base, params={name: canary})
        if resp is not None and canary in (resp.text or ""):
            found.append(Param(name=name, location="query", source="reflection_probe", sample_value=canary))
    return found


def run(ctx: WebReconContext) -> Dict[str, Any]:
    result: Dict[str, Any] = {"technique": NAME}
    if not ctx.profile.live:
        result["skipped"] = "host not live"
        return result

    tool = ctx.registry.choose(NAME)
    tool_params: List[Dict[str, Any]] = []
    if tool == "arjun":
        tr = ctx.registry.run(tool, ["-u", ctx.target, "-oJ", "-", "-q"],
                               timeout=ctx.http_timeout * 20, parse="json")
        if tr.ok and tr.parsed:
            tool_params = tr.parsed if isinstance(tr.parsed, list) else [tr.parsed]
    elif tool == "x8":
        tr = ctx.registry.run(tool, ["-u", ctx.target, "-o", "-"],
                               timeout=ctx.http_timeout * 20, parse="lines")
        if tr.ok:
            tool_params = [{"raw": ln} for ln in (tr.parsed or [])]
    elif tool == "paramspider":
        tr = ctx.registry.run(tool, ["-d", ctx.host, "-o", "/dev/stdout"],
                               timeout=ctx.http_timeout * 20, parse="lines")
        if tr.ok:
            for line in (tr.parsed or []):
                for name in parse_qs(urlparse(line).query):
                    tool_params.append({"name": name, "source_url": line})

    form_params = _params_from_forms(ctx)
    url_params = _params_from_urls(ctx)
    known_names = {p.name for p in form_params + url_params}
    probe_params = _reflection_probe(ctx, known_names)

    all_params = form_params + url_params + probe_params
    dedup: Dict[tuple, Param] = {}
    for p in all_params:
        dedup[(p.name, p.location)] = p

    result.update({
        "tool_used": tool,
        "tool_params": tool_params,
        "params": [p.to_dict() for p in dedup.values()],
        "param_count": len(dedup),
    })
    return result
