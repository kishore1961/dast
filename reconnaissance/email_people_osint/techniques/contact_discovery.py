## contact_discovery.py — technique #6: phone / address discovery
#
# Honest core (zero installs): regex phone numbers and physical-address hints out of the
# target's own pages (ctx.people_pages(), shared cache). WHOIS registrant contact data is
# mostly GDPR-redacted now, so the target's own /contact and /imprint pages are the
# reliable source — an org publishes its own phone/address there on purpose. The `whois`
# CLI is the optional Alternative for the rare zone that still exposes registrant details.
#
# Address extraction is intentionally light — a full postal-address parser is out of scope;
# we surface the lines around a phone/"address"/"headquarters" cue for an analyst to read.

from __future__ import annotations

import re
from typing import Any, Dict, List

from ..._config import log
from .._patterns import PHONE_RE
from ..context import PeopleReconContext

NAME = "contact_discovery"
PASSIVE = True
DEPENDS_ON: list = []
TOOLS = ["whois"]

_ADDRESS_CUE_RE = re.compile(
    r"(?im)^.{0,80}?\b(address|headquarters|located at|visit us|our office|"
    r"\d{1,5}\s+[A-Z][a-z]+\s+(?:street|st|avenue|ave|road|rd|blvd|lane|ln|drive|dr))\b.{0,80}$"
)
# Strip HTML tags so the visible-text cues match on real content, not markup.
_TAG_RE = re.compile(r"<[^>]+>")


def _normalise_phone(raw: str) -> str:
    cleaned = raw.strip()
    digits = re.sub(r"\D", "", cleaned)
    # 7..15 digits is the plausible-phone band (E.164 caps at 15); anything else is a
    # date, an ID, or a mis-grouped number.
    return cleaned if 7 <= len(digits) <= 15 else ""


def _via_whois(ctx: PeopleReconContext) -> List[str]:
    tr = ctx.registry.run("whois", [ctx.domain], timeout=30, parse="lines")
    ctx.record_request()
    if not tr.ok or not tr.parsed:
        return []
    out = []
    for line in tr.parsed:
        low = line.lower()
        if any(k in low for k in ("phone", "fax", "tel:")):
            for m in PHONE_RE.findall(line):
                p = _normalise_phone(m)
                if p:
                    out.append(p)
    return out


def run(ctx: PeopleReconContext) -> Dict[str, Any]:
    phones: List[str] = []
    addresses: List[str] = []

    for text in ctx.people_pages().values():
        visible = _TAG_RE.sub(" ", text)
        for m in PHONE_RE.findall(visible):
            p = _normalise_phone(m)
            if p:
                phones.append(p)
        for line in visible.splitlines():
            if _ADDRESS_CUE_RE.search(line):
                snippet = " ".join(line.split())[:160]
                if snippet:
                    addresses.append(snippet)

    if "whois" in TOOLS and ctx.registry.is_available("whois"):
        phones.extend(_via_whois(ctx))

    phones = sorted(set(phones))
    addresses = sorted(set(addresses))
    ctx.add_phones(phones)
    ctx.add_addresses(addresses)

    log.debug(f"  contact_discovery: {len(phones)} phones, {len(addresses)} address hints")
    return {
        "technique": NAME,
        "phones": phones,
        "addresses": addresses,
        "phone_count": len(phones),
        "address_count": len(addresses),
    }
