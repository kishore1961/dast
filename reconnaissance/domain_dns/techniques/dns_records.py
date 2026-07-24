## dns_records.py — technique #4: DNS record enum + SPF/DMARC/DKIM + DNSSEC
#
# Covers three README rows in one technique since they share the same query
# mechanism: standard record enumeration (A/AAAA/MX/NS/SOA/CNAME/TXT), TXT-parsed
# email-auth records (SPF/DMARC/DKIM), and a DNSSEC signed/unsigned check (DNSKEY
# presence). See reconnaissance/tools.md technique 4.

from __future__ import annotations

import re
from typing import Any, Dict, List

from ...models import Finding
from .._patterns import DKIM_SELECTOR_CANDIDATES, DMARC_PREFIX, SPF_PREFIX, SPF_WEAK_MARKERS
from ..context import DnsReconContext

NAME = "dns_records"
PASSIVE = True
DEPENDS_ON: list = []
TOOLS = ["dig"]

RECORD_TYPES = ["A", "AAAA", "MX", "NS", "TXT", "CNAME"]


def _dig_query(ctx: DnsReconContext, rdtype: str) -> List[str]:
    tr = ctx.registry.run("dig", ["+short", ctx.target, rdtype], timeout=10, parse="lines")
    if not tr.ok:
        return []
    return [ln.rstrip(".") for ln in (tr.parsed or []) if ln.strip()]


def _query(ctx: DnsReconContext, tool: str, rdtype: str) -> List[str]:
    if tool == "dig":
        values = _dig_query(ctx, rdtype)
        if values:
            return _strip_txt_quotes(values, rdtype)
    return _strip_txt_quotes(ctx.resolve(ctx.target, rdtype), rdtype)


def _strip_txt_quotes(values: List[str], rdtype: str) -> List[str]:
    """Both `dig +short` and dnspython render TXT records with literal wrapping
    quotes (e.g. '"v=spf1 mx/24 -all"') since a TXT record is logically a
    character-string — strip them so string-prefix checks like _parse_spf's
    txt.startswith("v=spf1") actually match. Confirmed as a real bug via a live run:
    testfire.net clearly has an SPF record in its raw TXT data but _parse_spf()
    reported none found before this fix."""
    if rdtype != "TXT":
        return values
    return [v.strip('"') for v in values]


def _parse_spf(txt_records: List[str]) -> Dict[str, Any]:
    for txt in txt_records:
        if txt.startswith(SPF_PREFIX):
            weak = [m for m in SPF_WEAK_MARKERS if m in txt]
            return {"record": txt, "weak_markers": weak}
    return {}


def _parse_dmarc(ctx: DnsReconContext, tool: str) -> Dict[str, Any]:
    txt_records = _query_txt_for(ctx, tool, f"_dmarc.{ctx.target}")
    for txt in txt_records:
        if txt.startswith(DMARC_PREFIX):
            return {"record": txt}
    return {}


def _query_txt_for(ctx: DnsReconContext, tool: str, name: str) -> List[str]:
    if tool == "dig":
        tr = ctx.registry.run("dig", ["+short", name, "TXT"], timeout=10, parse="lines")
        if tr.ok and tr.parsed:
            return [ln.strip('"') for ln in tr.parsed if ln.strip()]
    return [r.strip('"') for r in ctx.resolve(name, "TXT")]


def _probe_dkim(ctx: DnsReconContext, tool: str) -> List[Dict[str, str]]:
    found = []
    for selector in DKIM_SELECTOR_CANDIDATES:
        name = f"{selector}._domainkey.{ctx.target}"
        txt_records = _query_txt_for(ctx, tool, name)
        for txt in txt_records:
            if "v=dkim1" in txt.lower() or "p=" in txt.lower():
                found.append({"selector": selector, "record": txt[:300]})
    return found


def run(ctx: DnsReconContext) -> Dict[str, Any]:
    tool = ctx.registry.choose(NAME)

    records: Dict[str, List[str]] = {}
    for rdtype in RECORD_TYPES:
        records[rdtype] = _query(ctx, tool, rdtype)

    ctx.profile.records.a = records.get("A", [])
    ctx.profile.records.aaaa = records.get("AAAA", [])
    ctx.profile.records.mx = records.get("MX", [])
    ctx.profile.records.ns = records.get("NS", [])
    ctx.profile.records.txt = records.get("TXT", [])
    ctx.profile.records.cname = (records.get("CNAME") or [None])[0]
    ctx.profile.nameservers = records.get("NS", [])

    spf = _parse_spf(records.get("TXT", []))
    dmarc = _parse_dmarc(ctx, tool)
    dkim = _probe_dkim(ctx, tool)

    ctx.profile.records.spf = spf.get("record")
    ctx.profile.records.dmarc = dmarc.get("record")
    ctx.profile.records.dkim = [d["selector"] for d in dkim]

    if spf.get("weak_markers"):
        ctx.add_finding(Finding(
            technique=NAME, title=f"Weak SPF policy ({', '.join(spf['weak_markers'])})",
            severity="low", url=ctx.target, evidence=spf.get("record", ""),
        ))
    if not dmarc:
        ctx.add_finding(Finding(
            technique=NAME, title="No DMARC record found",
            severity="info", url=ctx.target,
            evidence="Domain has no _dmarc TXT record — spoofed mail from this domain isn't policy-rejected.",
        ))

    dnskey = _query(ctx, tool, "DNSKEY") if tool != "dig" else _dig_query(ctx, "DNSKEY")
    dnssec_signed = bool(dnskey)
    ctx.profile.records.dnssec_signed = dnssec_signed

    return {
        "technique": NAME,
        "tool_used": tool,
        "records": records,
        "spf": spf,
        "dmarc": dmarc,
        "dkim_selectors_found": dkim,
        "dnssec_signed": dnssec_signed,
    }
