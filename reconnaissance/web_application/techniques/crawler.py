## crawler.py — technique #3: crawling / spidering
#
# Breadth crawl to build the URL map param_discovery/js_recon/third_party consume (see
# DEPENDS_ON in those modules). Deliberately stays shallow — deep per-page extraction
# (forms/params/cookies) is attack_surface/'s job, not this one's; see
# reconnaissance/web_application/README.md's "Relationship to attack_surface" section.

from __future__ import annotations

from collections import deque
from typing import Any, Dict, List
from urllib.parse import urljoin

from bs4 import BeautifulSoup

from ..._helpers import host_of, normalize_url
from ..context import WebReconContext

NAME = "crawler"
PASSIVE = False
DEPENDS_ON = ["http_probe"]
TOOLS = ["katana", "hakrawler", "gau"]

MAX_DEPTH = 2
MAX_PAGES = 40


def _bfs_crawl(ctx: WebReconContext) -> Dict[str, Any]:
    start = ctx.homepage_url or ctx.target
    visited = set()
    queue = deque([(start, 0)])
    discovered_urls: List[str] = []
    js_urls: List[str] = []
    forms: List[Dict[str, Any]] = []

    while queue and len(visited) < MAX_PAGES:
        url, depth = queue.popleft()
        norm = normalize_url(url)
        if norm in visited or host_of(url) != ctx.host:
            continue
        visited.add(norm)

        if depth == 0 and ctx.homepage_html:
            html = ctx.homepage_html
        else:
            resp = ctx.get(url)
            if resp is None or "text/html" not in resp.headers.get("Content-Type", ""):
                continue
            html = resp.text or ""

        discovered_urls.append(norm)
        try:
            soup = BeautifulSoup(html, "html.parser")
        except Exception:
            continue

        for a in soup.find_all("a", href=True):
            href = a["href"].strip()
            if not href or href.startswith(("javascript:", "mailto:", "tel:")):
                continue
            link = urljoin(url, href).split("#")[0]
            if host_of(link) == ctx.host and depth < MAX_DEPTH:
                queue.append((link, depth + 1))

        for script in soup.find_all("script", src=True):
            js_urls.append(urljoin(url, script["src"]))

        for form in soup.find_all("form"):
            inputs = [
                i.get("name") for i in form.find_all(["input", "textarea", "select"])
                if i.get("name")
            ]
            forms.append({
                "page": norm,
                "action": urljoin(url, form.get("action", "") or url),
                "method": (form.get("method") or "GET").upper(),
                "inputs": inputs,
            })

    # SPA heuristic: if a same-origin crawl of a live page found essentially nothing,
    # the content is likely client-rendered. Best-effort retry via a headless browser
    # (already a project dependency — see attack_surface/_config.py's same fallback
    # pattern) so single-page apps aren't reported as having zero pages.
    if len(discovered_urls) <= 1:
        rendered = _try_rendered_crawl(ctx)
        discovered_urls.extend(u for u in rendered if u not in discovered_urls)

    return {"urls": discovered_urls, "js_urls": js_urls, "forms": forms}


def _try_rendered_crawl(ctx: WebReconContext) -> List[str]:
    try:
        try:
            from playwright.sync_api import sync_playwright
        except ImportError:
            from patchright.sync_api import sync_playwright
    except ImportError:
        return []

    urls: List[str] = []
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            page = browser.new_context(ignore_https_errors=True).new_page()
            page.goto(ctx.target, wait_until="networkidle", timeout=int(ctx.http_timeout * 1000) * 2)
            hrefs = page.eval_on_selector_all("a[href]", "els => els.map(e => e.href)")
            urls = [normalize_url(h) for h in hrefs if host_of(h) == ctx.host]
            browser.close()
    except Exception:
        return []
    return urls


def run(ctx: WebReconContext) -> Dict[str, Any]:
    result: Dict[str, Any] = {"technique": NAME}
    if not ctx.profile.live:
        result["skipped"] = "host not live"
        return result

    tool = ctx.registry.choose(NAME)
    tool_urls: List[str] = []
    if tool == "katana":
        tr = ctx.registry.run(tool, ["-u", ctx.target, "-silent", "-d", "2", "-jc"],
                               timeout=ctx.http_timeout * 12, parse="lines")
        if tr.ok:
            tool_urls = tr.parsed or []
    elif tool == "hakrawler":
        tr = ctx.registry.run(tool, ["-d", "2"], timeout=ctx.http_timeout * 12,
                               parse="lines", input_text=ctx.target + "\n")
        if tr.ok:
            tool_urls = tr.parsed or []
    elif tool == "gau":
        tr = ctx.registry.run(tool, [ctx.host], timeout=ctx.http_timeout * 12, parse="lines")
        if tr.ok:
            tool_urls = tr.parsed or []

    crawl = _bfs_crawl(ctx)
    all_urls = list(dict.fromkeys(tool_urls + crawl["urls"]))

    ctx.record_urls(all_urls, source=NAME)
    ctx.record_js_urls(crawl["js_urls"])
    ctx.forms.extend(crawl["forms"])

    result.update({
        "tool_used": tool,
        "tool_url_count": len(tool_urls),
        "urls": all_urls,
        "js_urls": list(dict.fromkeys(crawl["js_urls"])),
        "forms": crawl["forms"],
        "url_count": len(all_urls),
    })
    return result
