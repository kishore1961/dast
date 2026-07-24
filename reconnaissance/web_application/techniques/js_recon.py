## js_recon.py — technique #8: JS file analysis / endpoint & secret mining
#
# Depends on crawler for the JS URL set (ctx.js_urls). Reuses
# attack_surface/_patterns.py's SECRET_PATTERNS rather than re-authoring secret regexes
# — see reconnaissance/tools.md technique 8.

from __future__ import annotations

import re
from typing import Any, Dict, List

from ..._helpers import extract_paths_from_text
from ...models import Finding
from .._patterns import SECRET_PATTERNS, VENDOR_JS_MARKERS
from ..context import WebReconContext

NAME = "js_recon"
PASSIVE = True  # analysis of already-fetched/crawled JS; the fetch itself is a light GET
DEPENDS_ON = ["crawler"]
TOOLS = ["nuclei"]

MAX_JS_FILES = 25


def _is_vendor_bundle(js_url: str) -> bool:
    lowered = js_url.lower()
    return any(marker in lowered for marker in VENDOR_JS_MARKERS)


def _extract_secrets(text: str) -> List[Dict[str, str]]:
    hits = []
    for pattern, label in SECRET_PATTERNS:
        for match in re.finditer(pattern, text):
            value = match.group(1) if match.groups() else match.group(0)
            hits.append({"type": label, "value_preview": value[:12] + "...(redacted)"})
    return hits


def run(ctx: WebReconContext) -> Dict[str, Any]:
    result: Dict[str, Any] = {"technique": NAME}
    if not ctx.profile.live:
        result["skipped"] = "host not live"
        return result

    js_urls = list(ctx.js_urls)[:MAX_JS_FILES]
    endpoints: List[str] = []
    secrets: List[Dict[str, Any]] = []
    analyzed = 0

    for js_url in js_urls:
        resp = ctx.get(js_url)
        if resp is None or resp.status_code != 200:
            continue
        analyzed += 1
        text = resp.text or ""
        found_paths = extract_paths_from_text(text)
        endpoints.extend(found_paths)

        if _is_vendor_bundle(js_url):
            continue  # third-party library code, not the target's own secrets

        for secret in _extract_secrets(text):
            secret["source_js"] = js_url
            secrets.append(secret)
            ctx.add_finding(Finding(
                technique=NAME, title=f"Possible {secret['type']} in JS",
                severity="high", url=js_url, evidence=secret["value_preview"],
            ))

    endpoints = list(dict.fromkeys(endpoints))
    ctx.record_urls(endpoints, source=NAME)

    result.update({
        "js_files_seen": len(js_urls),
        "js_files_analyzed": analyzed,
        "endpoints_found": endpoints,
        "secrets_found": secrets,
        "secret_count": len(secrets),
    })
    return result
