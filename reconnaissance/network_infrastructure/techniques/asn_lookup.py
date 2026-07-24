## asn_lookup.py — technique #1: IP resolution + ASN lookup
#
# ctx.ips is already resolved by NetworkReconContext.__init__ — this technique's job is
# to map each in-scope IP to its owning ASN/org, which everything downstream (cdn_waf_detect,
# cloud_fingerprint) keys off. Team Cymru's IP-to-ASN DNS service (origin.asn.cymru.com /
# asn.cymru.com) is the Python fallback: two plain DNS TXT lookups via dnspython (already a
# hard dependency, see reconnaissance/tools.md), no API key, no rate limit worth worrying
# about at recon scale — the same "always available, zero install" bar every other
# domain's fallback holds itself to.

from __future__ import annotations

from typing import Any, Dict, Optional

import dns.resolver

from ..._config import log
from ..context import NetworkReconContext

NAME = "asn_lookup"
PASSIVE = True
DEPENDS_ON: list = []
TOOLS = ["asnmap", "whois"]

_CYMRU_TIMEOUT = 5


def _via_asnmap(ctx: NetworkReconContext, ip: str) -> Optional[Dict[str, Any]]:
    tr = ctx.registry.run("asnmap", ["-i", ip, "-j", "-silent"], timeout=15, parse="json")
    ctx.record_probe()
    if not tr.ok or not tr.parsed:
        return None
    entry = tr.parsed[0] if isinstance(tr.parsed, list) and tr.parsed else tr.parsed
    if not isinstance(entry, dict):
        return None
    asn = str(entry.get("as_number") or entry.get("asn") or "").lstrip("AS")
    org = entry.get("as_name") or entry.get("org") or ""
    if not asn:
        return None
    return {"asn": asn, "org": org, "source": "asnmap"}


def _via_whois_ip(ctx: NetworkReconContext, ip: str) -> Optional[Dict[str, Any]]:
    tr = ctx.registry.run("whois", [ip], timeout=15)
    ctx.record_probe()
    if not tr.ok or not tr.stdout:
        return None
    asn = org = ""
    for line in tr.stdout.splitlines():
        lowered = line.lower()
        if not asn and (lowered.startswith("originas:") or lowered.startswith("origin:") or "aut-num" in lowered):
            asn = line.split(":", 1)[-1].strip().lstrip("AS")
        if not org and (lowered.startswith("orgname:") or lowered.startswith("org-name:") or lowered.startswith("netname:")):
            org = line.split(":", 1)[-1].strip()
    if not asn and not org:
        return None
    return {"asn": asn, "org": org, "source": "whois"}


def _cymru_txt(qname: str) -> Optional[str]:
    try:
        resolver = dns.resolver.Resolver()
        resolver.timeout = _CYMRU_TIMEOUT
        resolver.lifetime = _CYMRU_TIMEOUT
        answer = resolver.resolve(qname, "TXT")
        for rdata in answer:
            return b"".join(rdata.strings).decode("utf-8", errors="replace")
    except Exception as e:
        log.debug(f"  Team Cymru lookup failed for {qname}: {e}")
    return None


def _via_team_cymru(ctx: NetworkReconContext, ip: str) -> Optional[Dict[str, Any]]:
    """Two TXT lookups: reversed-IP.origin.asn.cymru.com -> "ASN | prefix | CC |
    registry | date", then AS<asn>.asn.cymru.com -> "ASN | CC | registry | date | org
    name". See https://www.team-cymru.com/ip-asn-mapping (DNS method) — no key, no
    install, just dnspython (already a hard dependency)."""
    ctx.record_probe()
    reversed_ip = ".".join(reversed(ip.split(".")))
    origin_txt = _cymru_txt(f"{reversed_ip}.origin.asn.cymru.com")
    if not origin_txt:
        return None
    fields = [f.strip() for f in origin_txt.strip('"').split("|")]
    if not fields or not fields[0]:
        return None
    asn = fields[0].split()[0]  # a prefix can map to multiple ASNs, space-separated; take the first

    ctx.record_probe()
    org = ""
    org_txt = _cymru_txt(f"AS{asn}.asn.cymru.com")
    if org_txt:
        org_fields = [f.strip() for f in org_txt.strip('"').split("|")]
        if org_fields:
            org = org_fields[-1]

    return {"asn": asn, "org": org, "prefix": fields[1] if len(fields) > 1 else "", "source": "team_cymru_dns"}


def run(ctx: NetworkReconContext) -> Dict[str, Any]:
    ips = ctx.scoped_ips()
    if not ips:
        return {"technique": NAME, "skipped": "no in-scope IP resolved for target"}

    tool = ctx.registry.choose(NAME)
    per_ip: Dict[str, Dict[str, Any]] = {}

    for ip in ips:
        info = None
        if tool == "asnmap":
            info = _via_asnmap(ctx, ip)
        elif tool == "whois":
            info = _via_whois_ip(ctx, ip)
        if info is None:
            info = _via_team_cymru(ctx, ip)
        if info:
            per_ip[ip] = info

    # Use the first IP with a resolved ASN as the host-level summary (mirrors how
    # cert_inspect treats "the" live cert — one representative answer, full detail
    # in per_ip for anyone who needs it).
    primary = next(iter(per_ip.values()), None)
    if primary:
        ctx.profile.asn = primary.get("asn", "")
        ctx.profile.asn_org = primary.get("org", "")

    return {
        "technique": NAME,
        "tool_used": tool,
        "ips": ips,
        "per_ip": per_ip,
        "asn": ctx.profile.asn,
        "asn_org": ctx.profile.asn_org,
    }
