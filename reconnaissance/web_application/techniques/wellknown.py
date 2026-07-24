## wellknown.py — technique #4: robots.txt / sitemap.xml / security.txt
#
# No dedicated tool exists for this (see reconnaissance/tools.md technique 4) — it's
# always three direct GET requests. Extracted paths are fed back into the crawl set.

from __future__ import annotations

import re
from typing import Any, Dict, List
from xml.etree import ElementTree

from ..context import WebReconContext

NAME = "wellknown"
# Sends 3+ real requests of its own (robots.txt, security.txt, sitemap.xml) beyond
# http_probe's baseline fetch — it doesn't just reuse already-captured data, so it does
# not qualify as passive even though it's read-only/low-risk. (Previously mis-tagged
# True; fixed alongside the http_probe fix — see that module's comment.)
PASSIVE = False
DEPENDS_ON = ["http_probe"]
TOOLS: list = []

_DISALLOW_RE = re.compile(r"^(?:Allow|Disallow):\s*(\S+)", re.IGNORECASE | re.MULTILINE)
_SITEMAP_RE = re.compile(r"^Sitemap:\s*(\S+)", re.IGNORECASE | re.MULTILINE)


def _parse_robots(text: str) -> Dict[str, Any]:
    paths = _DISALLOW_RE.findall(text)
    sitemaps = _SITEMAP_RE.findall(text)
    return {"disclosed_paths": list(dict.fromkeys(paths)), "sitemaps": list(dict.fromkeys(sitemaps))}


def _parse_sitemap(text: str) -> List[str]:
    urls: List[str] = []
    try:
        root = ElementTree.fromstring(text)
        for elem in root.iter():
            if elem.tag.endswith("loc") and elem.text:
                urls.append(elem.text.strip())
    except ElementTree.ParseError:
        urls = re.findall(r"<loc>(.*?)</loc>", text, re.IGNORECASE)
    return urls


def run(ctx: WebReconContext) -> Dict[str, Any]:
    result: Dict[str, Any] = {"technique": NAME}
    if not ctx.profile.live:
        result["skipped"] = "host not live"
        return result

    found_urls: List[str] = []

    robots = ctx.get("/robots.txt")
    if robots is not None and robots.status_code == 200:
        parsed = _parse_robots(robots.text or "")
        result["robots_txt"] = parsed
        found_urls.extend(parsed["disclosed_paths"])
        found_urls.extend(parsed["sitemaps"])

    security_txt = ctx.get("/.well-known/security.txt") or ctx.get("/security.txt")
    if security_txt is not None and security_txt.status_code == 200:
        contact = re.findall(r"^Contact:\s*(\S+)", security_txt.text or "", re.IGNORECASE | re.MULTILINE)
        result["security_txt"] = {"present": True, "contacts": contact, "raw": security_txt.text[:2000]}

    sitemap_urls = list(result.get("robots_txt", {}).get("sitemaps", [])) or ["/sitemap.xml"]
    for sitemap_url in sitemap_urls[:5]:
        resp = ctx.get(sitemap_url)
        if resp is not None and resp.status_code == 200 and resp.text:
            sitemap_locs = _parse_sitemap(resp.text)
            found_urls.extend(sitemap_locs)
            result.setdefault("sitemap_urls", []).extend(sitemap_locs)

    found_urls = list(dict.fromkeys(found_urls))
    ctx.record_urls(found_urls, source=NAME)
    ctx.wellknown = result

    result["disclosed_url_count"] = len(found_urls)
    return result
