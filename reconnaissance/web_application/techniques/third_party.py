## third_party.py — technique #15: third-party integration mapping
#
# Extracts external (off-host) script/link/img sources from the homepage + crawled JS
# URLs and classifies them via THIRD_PARTY_CATEGORIES. See reconnaissance/tools.md
# technique 15.

from __future__ import annotations

from typing import Any, Dict, List
from urllib.parse import urlparse

from bs4 import BeautifulSoup

from ..._helpers import host_of
from .._patterns import THIRD_PARTY_CATEGORIES
from ..context import WebReconContext

NAME = "third_party"
PASSIVE = True
DEPENDS_ON = ["crawler"]
TOOLS = ["webanalyze", "retire"]


def _classify(domain: str) -> str:
    for category, domains in THIRD_PARTY_CATEGORIES.items():
        if any(d in domain for d in domains):
            return category
    return "other"


def _external_hosts_from_html(html: str, own_host: str) -> List[str]:
    if not html:
        return []
    try:
        soup = BeautifulSoup(html, "html.parser")
    except Exception:
        return []
    hosts = set()
    for tag, attr in (("script", "src"), ("link", "href"), ("img", "src"), ("iframe", "src")):
        for el in soup.find_all(tag, **{attr: True}):
            url = el[attr]
            if not url.startswith(("http://", "https://", "//")):
                continue
            h = host_of(url if "://" in url else f"https:{url}")
            if h and h != own_host:
                hosts.add(h)
    return sorted(hosts)


def run(ctx: WebReconContext) -> Dict[str, Any]:
    result: Dict[str, Any] = {"technique": NAME}
    if not ctx.profile.live:
        result["skipped"] = "host not live"
        return result

    tool = None
    tool_output = None
    if not ctx.only_passive:
        # webanalyze/retire independently hit the target — see tech_fingerprint.py's
        # equivalent gate for why this must not run in passive mode.
        tool = ctx.registry.choose(NAME)
        if tool == "webanalyze":
            tr = ctx.registry.run(tool, ["-host", ctx.target, "-silent"], parse="json")
            if tr.ok and tr.parsed:
                tool_output = tr.parsed

    external_hosts = _external_hosts_from_html(ctx.homepage_html, ctx.host)
    classified = [{"host": h, "category": _classify(h)} for h in external_hosts]

    result.update({
        "tool_used": tool,
        "tool_output": tool_output,
        "external_hosts": classified,
        "categories_seen": sorted({c["category"] for c in classified}),
    })
    return result
