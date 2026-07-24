## paste_monitor.py — technique #3: paste-site monitoring
#
# The weakest keyless story in this domain, stated honestly (same spirit as
# network_infrastructure's UDP-ambiguity note): Pastebin's scraping API is paid, and
# unauthenticated paste search is heavily rate-limited/unreliable. This technique reuses
# search_dorking.py's DuckDuckGo-HTML-scrape machinery (same package, intra-domain reuse
# — not the cross-domain kind this module otherwise avoids) scoped to the
# `site:pastebin.com <domain>` dork, fetches each hit's raw-text endpoint, and reuses
# code_dorking.py's SECRET_PATTERNS scanner. Reports `reliable` separately from
# `paste_urls` — a genuinely empty result and a blocked/rate-limited search look
# different in the data, not just "found nothing" both times.
# See reconnaissance/tools.md technique 3.

from __future__ import annotations

import re
from typing import Any, Dict, List, Tuple
from urllib.parse import urlparse

from ..._config import log
from ...models import Finding
from ..context import ContentReconContext
from ..models import Leak
from .code_dorking import scan_snippet_for_secrets
from .search_dorking import _DDG_RESULT_RE, _extract_ddg_result_url

NAME = "paste_monitor"
PASSIVE = True
DEPENDS_ON: list = []
TOOLS: list = []

PASTE_SEARCH_QUERY = "site:pastebin.com {domain}"
MAX_PASTES_TO_SCAN = 10


def _best_effort_paste_search(ctx: ContentReconContext, domain: str) -> Tuple[List[str], bool]:
    """Best-effort: search-scoped paste lookup via the same DDG HTML endpoint
    search_dorking uses. Returns (urls, reliable) — reliable=False means the search
    itself was blocked/rate-limited (not that zero pastes exist)."""
    query = PASTE_SEARCH_QUERY.format(domain=domain)
    resp = ctx.get(
        "https://html.duckduckgo.com/html/", params={"q": query},
        headers={"Referer": "https://duckduckgo.com/"},
    )
    if resp is None or resp.status_code != 200:
        log.debug(f"  Paste search blocked/failed for domain {domain!r}")
        return [], False

    urls: List[str] = []
    seen = set()
    for href in _DDG_RESULT_RE.findall(resp.text):
        url = _extract_ddg_result_url(href)
        if url and "pastebin.com" in url and url not in seen:
            seen.add(url)
            urls.append(url)
    return urls[:MAX_PASTES_TO_SCAN], True


def _to_raw_url(paste_url: str) -> str:
    """pastebin.com/<id> -> pastebin.com/raw/<id> (publicly accessible for public
    pastes, no key needed)."""
    parsed = urlparse(paste_url)
    path = parsed.path.strip("/")
    if path and not path.startswith("raw/"):
        return f"https://pastebin.com/raw/{path}"
    return paste_url


def _scan_paste(ctx: ContentReconContext, url: str) -> List[Leak]:
    resp = ctx.get(_to_raw_url(url))
    if resp is None or resp.status_code != 200 or not resp.text:
        return []
    return [
        Leak(type=hit["type"], source="pastebin", ref=url, evidence=hit["evidence"])
        for hit in scan_snippet_for_secrets(resp.text)
    ]


def run(ctx: ContentReconContext) -> Dict[str, Any]:
    paste_urls, reliable = _best_effort_paste_search(ctx, ctx.domain)

    leaks: List[Leak] = []
    for url in paste_urls:
        for leak in _scan_paste(ctx, url):
            ctx.add_leak(leak)
            leaks.append(leak)
            ctx.add_finding(Finding(
                technique=NAME, title=f"Possible {leak.type} leaked on a paste site",
                severity="high", url=leak.ref, evidence=leak.evidence,
            ))

    return {
        "technique": NAME,
        "paste_urls": paste_urls,
        "leaks": [l.to_dict() for l in leaks],
        "reliable": reliable,
        "note": "Keyless paste search is rate-limited/unreliable; absence of results is not proof of no leaks.",
    }
