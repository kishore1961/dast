## key_leaks.py — technique #6: leaked cloud keys/tokens
#
# `gitleaks`/`trufflehog` are documented Alts, not wired: both scan a LOCAL clone or
# filesystem, not a remote URL, so they aren't auto-invokable against a live target in
# this pipeline (same "documented, not wired" precedent certificates_identity/
# cert_inspect.py sets for sslscan/testssl). The actually-implemented path fetches the
# target's own homepage (one unavoidable baseline fetch, same PASSIVE reasoning
# http_probe/cert_inspect already use) plus its same-origin external JS files, and
# regex-matches both attack_surface/_patterns.SECRET_PATTERNS (reused, not re-authored —
# same precedent content_discovery/code_dorking.py and web_application/js_recon.py set)
# and this domain's own _patterns.CLOUD_KEY_PATTERNS (AWS/GCP/Azure-specific shapes).
#
# Different "where" than content_discovery's code_dorking/paste_monitor: those look in
# THIRD-PARTY places (GitHub, Pastebin); this looks at what the target ITSELF is
# currently serving. See reconnaissance/tools.md technique 6.

from __future__ import annotations

import re
from typing import Any, Dict, List
from urllib.parse import urljoin, urlparse

from ...models import Finding, Leak
from .._patterns import CLOUD_KEY_PATTERNS
from ..context import CloudReconContext

from attack_surface._patterns import SECRET_PATTERNS

NAME = "key_leaks"
PASSIVE = True
DEPENDS_ON: list = []
TOOLS = ["gitleaks", "trufflehog"]

MAX_JS_FILES = 15
_SCRIPT_SRC_RE = re.compile(r'<script[^>]+src=["\']([^"\']+)["\']', re.IGNORECASE)


def same_origin_js_urls(domain: str, homepage_url: str, html: str) -> List[str]:
    urls: List[str] = []
    for m in _SCRIPT_SRC_RE.finditer(html or ""):
        src = m.group(1)
        absolute = urljoin(homepage_url, src)
        if urlparse(absolute).netloc.split(":")[0].lower().endswith(domain):
            urls.append(absolute)
    seen = set()
    deduped = []
    for u in urls:
        if u not in seen:
            seen.add(u)
            deduped.append(u)
    return deduped[:MAX_JS_FILES]


def _redact(snippet: str) -> str:
    if len(snippet) <= 12:
        return "*" * len(snippet)
    return f"{snippet[:6]}…redacted…{snippet[-4:]}"


def scan_for_secrets(text: str) -> List[Dict[str, str]]:
    hits: List[Dict[str, str]] = []
    for pattern, label in SECRET_PATTERNS:
        m = re.search(pattern, text, re.IGNORECASE)
        if m:
            hits.append({"type": label, "evidence": _redact(m.group(0))})
    for pattern, label in CLOUD_KEY_PATTERNS:
        m = pattern.search(text)
        if m:
            hits.append({"type": label, "evidence": _redact(m.group(0))})
    return hits


def _record_hits(ctx: CloudReconContext, hits: List[Dict[str, str]], source: str, ref: str) -> List[Leak]:
    leaks = []
    for hit in hits:
        leak = Leak(type=hit["type"], source=source, ref=ref, evidence=hit["evidence"])
        ctx.add_leak(leak)
        leaks.append(leak)
        ctx.add_finding(Finding(
            technique=NAME, title=f"Possible {hit['type']} leaked ({source})",
            severity="high", url=ref, evidence=hit["evidence"],
        ))
    return leaks


def run(ctx: CloudReconContext) -> Dict[str, Any]:
    homepage_url = f"https://{ctx.domain}/"
    resp = ctx.get(homepage_url)
    if resp is None:
        return {"technique": NAME, "skipped": "homepage unreachable", "js_files_scanned": 0, "leaks": []}

    html = resp.text or ""
    leaks = _record_hits(ctx, scan_for_secrets(html), "target_homepage", homepage_url)

    js_urls = same_origin_js_urls(ctx.domain, homepage_url, html)
    scanned = 0
    for js_url in js_urls:
        js_resp = ctx.get(js_url)
        if js_resp is None or not js_resp.text:
            continue
        scanned += 1
        leaks.extend(_record_hits(ctx, scan_for_secrets(js_resp.text), "target_js", js_url))

    return {
        "technique": NAME,
        "homepage": homepage_url,
        "js_files_found": len(js_urls),
        "js_files_scanned": scanned,
        "leaks": [l.to_dict() for l in leaks],
    }
