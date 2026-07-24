## wayback.py — technique #4: cached / archived pages  [ANCHOR TECHNIQUE]
#
# The strongest, most reliable technique in this domain — keyless and high-yield. `gau`
# (✓ installed, already in the catalog; also used as a light passive alt by
# web_application/crawler) is the Primary, `waybackurls` the Alt, and the Wayback Machine
# CDX API the always-available Python fallback:
#   http://web.archive.org/cdx/search/cdx?url=*.<domain>/*&output=json&collapse=urlkey
# Everything downstream (doc_metadata, bucket_discovery) reads the URL set this produces.
# See reconnaissance/tools.md technique 4.

from __future__ import annotations

from typing import Any, Dict, List

from ..._config import RECON_WAYBACK_LIMIT, log
from ..context import ContentReconContext

NAME = "wayback"
PASSIVE = True
DEPENDS_ON: list = []
TOOLS = ["gau", "waybackurls"]

CDX_URL = "http://web.archive.org/cdx/search/cdx"
CDX_TIMEOUT = 45  # the CDX backend can be slow on large domains — same lesson as crt.sh


def _via_gau(ctx: ContentReconContext, domain: str) -> List[str]:
    """Primary: `gau <domain> --subs` -> newline-delimited historical URLs."""
    tr = ctx.registry.run("gau", [domain, "--subs"], timeout=90, parse="lines")
    ctx.record_request()
    if not tr.ok or not tr.parsed:
        return []
    return [u for u in tr.parsed if u.strip()]


def _via_waybackurls(ctx: ContentReconContext, domain: str) -> List[str]:
    """Alt: `waybackurls <domain>` -> newline-delimited historical URLs."""
    tr = ctx.registry.run("waybackurls", [domain], timeout=90, parse="lines")
    ctx.record_request()
    if not tr.ok or not tr.parsed:
        return []
    return [u for u in tr.parsed if u.strip()]


def _via_cdx(ctx: ContentReconContext, domain: str) -> List[str]:
    """Fallback: Wayback CDX API — keyless, reliable. Collapses on urlkey to dedup, caps
    rows via RECON_WAYBACK_LIMIT."""
    resp = ctx.get(
        CDX_URL,
        params={
            "url": f"*.{domain}/*", "output": "json", "collapse": "urlkey",
            "fl": "original", "limit": str(RECON_WAYBACK_LIMIT),
        },
        timeout=CDX_TIMEOUT,
    )
    if resp is None or resp.status_code != 200:
        return []
    try:
        rows = resp.json()
    except ValueError as e:
        log.debug(f"  CDX response wasn't valid JSON: {e}")
        return []
    # First row is the header (["original"]); every row after is a one-element list.
    return [row[0] for row in rows[1:] if row]


def run(ctx: ContentReconContext) -> Dict[str, Any]:
    tool = ctx.registry.choose(NAME)
    urls: List[str] = []
    source = None

    if tool == "gau":
        urls = _via_gau(ctx, ctx.domain)
        source = "gau" if urls else None
    elif tool == "waybackurls":
        urls = _via_waybackurls(ctx, ctx.domain)
        source = "waybackurls" if urls else None

    if not urls:
        urls = _via_cdx(ctx, ctx.domain)
        source = "wayback_cdx" if urls else None

    for url in urls:
        ctx.add_url(url, source=NAME)

    return {
        "technique": NAME,
        "source": source,
        "url_count": len(urls),
        "urls": urls,
    }
