## search_dorking.py — technique #1: search-engine dorking
#
# Honest core: no free Google/Bing programmatic API exists, so the guaranteed deliverable
# is the *ready-to-run dork query set* (built from _patterns.DORK_TEMPLATES) that an
# analyst can paste into any engine. On top of that, a best-effort scrape of DuckDuckGo's
# HTML endpoint (html.duckduckgo.com/html/?q=) extracts result links when it isn't
# rate-limited — reported as best-effort, never as an authoritative "these are all the
# indexed pages." `googler` is the optional Primary when installed.
# See reconnaissance/tools.md technique 1.

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional
from urllib.parse import parse_qs, unquote, urlparse

from ..._config import log
from .._patterns import DORK_TEMPLATES
from ..context import ContentReconContext

NAME = "search_dorking"
PASSIVE = True
DEPENDS_ON: list = []
TOOLS = ["googler"]

# Best-effort sample, not exhaustive — firing all ~14 templates through a live backend
# risks rate-limiting for marginal extra yield; the full query set is always returned
# regardless (that's the guaranteed deliverable, see module docstring).
_QUERIES_TO_RUN = 5

_DDG_RESULT_RE = re.compile(r'<a[^>]+class="result__a"[^>]+href="([^"]+)"')


def _build_dork_queries(domain: str) -> List[str]:
    """Substitute the target domain into every DORK_TEMPLATES entry — the always-available
    core output, independent of any search backend."""
    return [t.format(domain=domain) for t in DORK_TEMPLATES]


def _via_googler(ctx: ContentReconContext, queries: List[str]) -> List[str]:
    """Primary: run each dork through `googler --json` and collect result URLs."""
    urls: List[str] = []
    seen = set()
    for q in queries[:_QUERIES_TO_RUN]:
        tr = ctx.registry.run("googler", ["--json", "-n", "10", "--np", q], timeout=30, parse="json")
        ctx.record_request()
        if not tr.ok or not tr.parsed:
            continue
        entries = tr.parsed if isinstance(tr.parsed, list) else [tr.parsed]
        for entry in entries:
            url = entry.get("url") if isinstance(entry, dict) else None
            if url and url not in seen:
                seen.add(url)
                urls.append(url)
    return urls


def _extract_ddg_result_url(href: str) -> Optional[str]:
    """DDG's HTML result links are wrapped in a redirect
    (//duckduckgo.com/l/?uddg=<encoded-url>&rut=...) — unwrap it, or pass through an
    already-absolute URL unchanged."""
    if "duckduckgo.com/l/" in href:
        absolute = href if href.startswith("http") else f"https:{href}"
        qs = parse_qs(urlparse(absolute).query)
        if "uddg" in qs:
            return unquote(qs["uddg"][0])
        return None
    if href.startswith("http"):
        return href
    return None


def _via_duckduckgo(ctx: ContentReconContext, queries: List[str]) -> List[str]:
    """Fallback: best-effort GET to html.duckduckgo.com/html/ and parse result anchors.
    Returns [] (not an error) when rate-limited/blocked."""
    urls: List[str] = []
    seen = set()
    for q in queries[:_QUERIES_TO_RUN]:
        resp = ctx.get(
            "https://html.duckduckgo.com/html/", params={"q": q},
            headers={"Referer": "https://duckduckgo.com/"},
        )
        if resp is None or resp.status_code != 200:
            log.debug(f"  DuckDuckGo HTML lookup failed/blocked for query: {q!r}")
            continue
        for href in _DDG_RESULT_RE.findall(resp.text):
            url = _extract_ddg_result_url(href)
            if url and url not in seen:
                seen.add(url)
                urls.append(url)
    return urls


def run(ctx: ContentReconContext) -> Dict[str, Any]:
    queries = _build_dork_queries(ctx.domain)
    ctx.profile.dork_queries = queries

    tool = ctx.registry.choose(NAME)
    if tool == "googler":
        result_urls = _via_googler(ctx, queries)
        backend = "googler"
    else:
        result_urls = _via_duckduckgo(ctx, queries)
        backend = "duckduckgo_html"

    for url in result_urls:
        ctx.add_url(url, source=NAME)

    return {
        "technique": NAME,
        "backend": backend,
        "dork_queries": queries,
        "queries_run": min(len(queries), _QUERIES_TO_RUN),
        "result_urls": result_urls,
        "note": "No free search API exists; dork_queries are the core deliverable, result_urls are best-effort.",
    }
