## reverse_dns.py — technique #5: reverse DNS / PTR
#
# Depends on dns_records (root A/AAAA) and subdomain_enum_passive (subdomain IPs) for
# the IP set to reverse-resolve — discovers other hostnames sharing the target's IP
# ranges. See reconnaissance/tools.md technique 5.

from __future__ import annotations

from typing import Any, Dict, List

import dns.reversename

from ..context import DnsReconContext

NAME = "reverse_dns"
PASSIVE = True
DEPENDS_ON = ["dns_records", "subdomain_enum_passive"]
TOOLS = ["dig"]

MAX_IPS = 100  # bound query volume


def _collect_ips(ctx: DnsReconContext) -> List[str]:
    ips: set = set(ctx.profile.records.a) | set(ctx.profile.records.aaaa)
    for sub in ctx.profile.subdomains:
        ips.update(sub.ips)
    return sorted(ips)[:MAX_IPS]


def _dig_ptr(ctx: DnsReconContext, ip: str) -> List[str]:
    tr = ctx.registry.run("dig", ["-x", ip, "+short"], timeout=10, parse="lines")
    if tr.ok and tr.parsed:
        return [ln.rstrip(".") for ln in tr.parsed if ln.strip()]
    return []


def run(ctx: DnsReconContext) -> Dict[str, Any]:
    ips = _collect_ips(ctx)
    if not ips:
        return {"technique": NAME, "skipped": "no IPs discovered yet"}

    tool = ctx.registry.choose(NAME)
    ptr_records: Dict[str, List[str]] = {}
    for ip in ips:
        hostnames = _dig_ptr(ctx, ip) if tool == "dig" else []
        if not hostnames:
            try:
                rev_name = dns.reversename.from_address(ip)
                hostnames = ctx.resolve(str(rev_name), "PTR")
            except Exception:
                hostnames = []
        if hostnames:
            ptr_records[ip] = hostnames
            for hostname in hostnames:
                if hostname.rstrip(".").lower().endswith(ctx.target):
                    ctx.add_subdomain(hostname.rstrip(".").lower(), source="reverse_dns", ips=[ip])

    return {
        "technique": NAME,
        "tool_used": tool,
        "ips_queried": len(ips),
        "ptr_records": ptr_records,
    }
