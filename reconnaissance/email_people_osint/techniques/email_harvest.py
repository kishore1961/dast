## email_harvest.py — technique #1: email harvesting
#
# Honest core (zero installs, zero API keys): scrape the target's own people-bearing
# pages (ctx.people_pages(): /, /contact, /about, /team, ...) for mailto: links and
# domain-matching email addresses. mailto: links are highest-signal (an author put the
# address there deliberately); a plain-text @domain match is next. Off-domain addresses
# found on those pages are recorded too but flagged by source, since they may be third
# parties (vendors, personal addresses) rather than the org's own accounts.
#
# theHarvester is the optional Primary (aggregates many passive sources); hunter.io's
# domain-search REST API is the keyed Alternative. See reconnaissance/tools.md.

from __future__ import annotations

from typing import Any, Dict, List

from ..._config import RECON_HUNTER_API_KEY, log
from .._patterns import EMAIL_RE, MAILTO_RE
from ..context import PeopleReconContext

NAME = "email_harvest"
PASSIVE = True
DEPENDS_ON: list = []
TOOLS = ["theharvester", "hunter_api"]


def _from_pages(ctx: PeopleReconContext) -> List[Dict[str, str]]:
    """Python fallback: mailto: + email regex over the shared page cache."""
    found: List[Dict[str, str]] = []
    seen = set()
    for url, text in ctx.people_pages().items():
        candidates = list(MAILTO_RE.findall(text)) + list(EMAIL_RE.findall(text))
        for raw in candidates:
            addr = raw.strip().strip(".").lower()
            if "@" not in addr or addr in seen:
                continue
            seen.add(addr)
            found.append({"address": addr, "page": url})
    return found


def _via_theharvester(ctx: PeopleReconContext) -> List[Dict[str, str]]:
    """Primary: theHarvester aggregates many passive sources. `-b all` is intentionally
    avoided (slow, and some sources need keys); the default source set is enough for the
    email deliverable. Output parsed from stdout lines that look like addresses."""
    tr = ctx.registry.run(
        "theharvester", ["-d", ctx.domain, "-b", "duckduckgo,crtsh,bing", "-l", "200"],
        timeout=120, parse="lines",
    )
    ctx.record_request()
    if not tr.ok or not tr.parsed:
        return []
    out: List[Dict[str, str]] = []
    seen = set()
    for line in tr.parsed:
        for m in EMAIL_RE.findall(line):
            addr = m.strip().lower()
            if addr not in seen:
                seen.add(addr)
                out.append({"address": addr, "page": "theharvester"})
    return out


def _via_hunter(ctx: PeopleReconContext) -> List[Dict[str, str]]:
    """Keyed Alternative: hunter.io domain-search returns known addresses + the
    email-format hint. Skipped gracefully (returns []) if the key is unset/quota hit."""
    if not RECON_HUNTER_API_KEY:
        return []
    resp = ctx.get(
        "https://api.hunter.io/v2/domain-search",
        params={"domain": ctx.domain, "api_key": RECON_HUNTER_API_KEY, "limit": 100},
    )
    if resp is None or resp.status_code != 200:
        log.debug("  hunter.io domain-search failed/quota-limited")
        return []
    try:
        data = resp.json().get("data", {})
    except ValueError:
        return []
    out = []
    for entry in data.get("emails", []):
        addr = (entry.get("value") or "").strip().lower()
        if addr:
            name = " ".join(x for x in (entry.get("first_name"), entry.get("last_name")) if x)
            out.append({"address": addr, "page": "hunter", "name": name})
    return out


def run(ctx: PeopleReconContext) -> Dict[str, Any]:
    tool = ctx.registry.choose(NAME)
    if tool == "theharvester":
        harvested, backend = _via_theharvester(ctx), "theharvester"
    elif tool == "hunter_api":
        harvested, backend = _via_hunter(ctx), "hunter"
    else:
        harvested, backend = _from_pages(ctx), "page_scrape"

    # The page-scrape fallback is always worth running even when a tool succeeded — the
    # target's own site is the most authoritative source and costs nothing extra once
    # people_pages() is cached. Merge it in.
    if backend != "page_scrape":
        harvested = harvested + _from_pages(ctx)

    on_domain, off_domain = [], []
    for rec in harvested:
        addr = rec["address"]
        ctx.add_email(addr, source=backend if addr.endswith("@" + ctx.domain) else f"{backend}:offdomain",
                      name=rec.get("name", ""))
        (on_domain if addr.endswith("@" + ctx.domain) else off_domain).append(addr)

    return {
        "technique": NAME,
        "backend": backend,
        "on_domain_emails": sorted(set(on_domain)),
        "off_domain_emails": sorted(set(off_domain)),
        "on_domain_count": len(set(on_domain)),
        "off_domain_count": len(set(off_domain)),
        "pages_scanned": len(ctx.people_pages()),
    }
