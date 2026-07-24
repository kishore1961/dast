## api_discovery.py — technique #7: API / GraphQL discovery
#
# Probes common Swagger/OpenAPI/GraphQL paths and, if a GraphQL endpoint responds,
# attempts an introspection query. See reconnaissance/tools.md technique 7.

from __future__ import annotations

import json
from typing import Any, Dict, List

from .._patterns import API_DOC_PATHS, GRAPHQL_INTROSPECTION_QUERY
from ..context import WebReconContext

NAME = "api_discovery"
PASSIVE = False
DEPENDS_ON = ["http_probe"]
TOOLS = ["kiterunner", "graphw00f", "nuclei"]


def _probe_doc_paths(ctx: WebReconContext) -> List[Dict[str, Any]]:
    hits = []
    for path in API_DOC_PATHS:
        resp = ctx.get(path)
        if resp is None or resp.status_code not in (200, 400, 401, 403):
            continue
        entry: Dict[str, Any] = {"path": path, "status": resp.status_code, "url": resp.url}
        if resp.status_code == 200 and "json" in resp.headers.get("Content-Type", ""):
            try:
                data = resp.json()
                if isinstance(data, dict) and ("paths" in data or "swagger" in data or "openapi" in data):
                    entry["type"] = "openapi_swagger"
                    entry["endpoint_count"] = len(data.get("paths", {}))
                    entry["endpoints"] = list(data.get("paths", {}).keys())[:100]
            except (ValueError, json.JSONDecodeError):
                pass
        hits.append(entry)
    return hits


def _try_graphql_introspection(ctx: WebReconContext, hits: List[Dict[str, Any]]) -> Dict[str, Any]:
    graphql_paths = [h["path"] for h in hits if "graphql" in h["path"].lower() or h["path"] in ("/graphql", "/gql")]
    if not graphql_paths:
        graphql_paths = ["/graphql"]
    for path in graphql_paths:
        resp = ctx.post(path, json=GRAPHQL_INTROSPECTION_QUERY)
        if resp is None:
            continue
        try:
            data = resp.json()
        except (ValueError, json.JSONDecodeError):
            continue
        schema = (data or {}).get("data", {}).get("__schema") if isinstance(data, dict) else None
        if schema:
            type_names = [t.get("name") for t in schema.get("types", []) if t.get("name")]
            return {
                "path": path, "introspection_enabled": True,
                "query_type": schema.get("queryType", {}).get("name"),
                "type_count": len(type_names), "sample_types": type_names[:30],
            }
        errors = (data or {}).get("errors") if isinstance(data, dict) else None
        if errors:
            return {"path": path, "introspection_enabled": False, "responded": True, "errors": errors}
    return {}


def run(ctx: WebReconContext) -> Dict[str, Any]:
    result: Dict[str, Any] = {"technique": NAME}
    if not ctx.profile.live:
        result["skipped"] = "host not live"
        return result

    tool = ctx.registry.choose(NAME)
    tool_output: Dict[str, Any] = {}
    if tool == "nuclei":
        tr = ctx.registry.run(tool, ["-u", ctx.target, "-tags", "exposures,api", "-silent", "-jsonl"],
                               timeout=ctx.http_timeout * 20, parse="json")
        if tr.ok and tr.parsed:
            tool_output["nuclei_findings"] = tr.parsed if isinstance(tr.parsed, list) else [tr.parsed]
    elif tool == "graphw00f":
        tr = ctx.registry.run(tool, ["-d", "-t", ctx.target], timeout=ctx.http_timeout * 15)
        if tr.ok:
            tool_output["graphw00f_output"] = tr.stdout[:3000]

    doc_hits = _probe_doc_paths(ctx)
    graphql_result = _try_graphql_introspection(ctx, doc_hits)

    discovered_urls = [h["url"] for h in doc_hits]
    ctx.record_urls(discovered_urls, source=NAME)

    result.update({
        "tool_used": tool,
        "tool_output": tool_output,
        "doc_endpoints": doc_hits,
        "graphql": graphql_result,
        "endpoint_count": len(doc_hits),
    })
    return result
