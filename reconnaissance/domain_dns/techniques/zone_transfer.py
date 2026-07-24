## zone_transfer.py — technique #7: zone transfer (AXFR)
#
# Depends on dns_records for the nameserver list. Attempted against every NS found —
# almost always refused by a properly configured server (that's the expected,
# harmless outcome), but a misconfigured one hands over the entire zone at once. See
# reconnaissance/tools.md technique 7.

from __future__ import annotations

import re
from typing import Any, Dict, List

import dns.exception
import dns.query
import dns.zone

from ...models import Finding
from ..context import DnsReconContext

NAME = "zone_transfer"
PASSIVE = False
DEPENDS_ON = ["dns_records"]
TOOLS = ["dig"]

AXFR_TIMEOUT = 10


def _dig_axfr(ctx: DnsReconContext, ns: str) -> List[str]:
    tr = ctx.registry.run("dig", ["axfr", ctx.target, f"@{ns}"], timeout=AXFR_TIMEOUT)
    if not tr.ok or "Transfer failed" in (tr.stdout or "") or not tr.stdout.strip():
        return []
    names = set()
    for line in tr.stdout.splitlines():
        if line.startswith(";") or not line.strip():
            continue
        name = line.split()[0].rstrip(".").lower()
        if name.endswith(ctx.target):
            names.add(name)
    return sorted(names)


def _dnspython_axfr(ctx: DnsReconContext, ns: str) -> List[str]:
    ns_ips = ctx.resolve(ns, "A")
    if not ns_ips:
        return []
    try:
        zone = dns.zone.from_xfr(dns.query.xfr(ns_ips[0], ctx.target, timeout=AXFR_TIMEOUT, lifetime=AXFR_TIMEOUT))
        names = []
        for name, _ in zone.nodes.items():
            full = str(name) if str(name) == "@" else f"{name}.{ctx.target}"
            full = full.rstrip(".").lower()
            if full == "@":
                full = ctx.target
            names.append(full)
        return sorted(set(names))
    except (dns.exception.FormError, dns.exception.DNSException, ConnectionError, OSError, EOFError):
        return []  # refused/timed out — the expected, harmless outcome
    except Exception:
        return []


def run(ctx: DnsReconContext) -> Dict[str, Any]:
    nameservers = ctx.profile.nameservers
    if not nameservers:
        return {"technique": NAME, "skipped": "no nameservers from dns_records"}

    tool = ctx.registry.choose(NAME)
    results: Dict[str, List[str]] = {}

    for ns in nameservers:
        names = _dig_axfr(ctx, ns) if tool == "dig" else []
        if not names:
            names = _dnspython_axfr(ctx, ns)
        if names:
            results[ns] = names
            ctx.profile.zone_transfer_succeeded.append(ns)
            for name in names:
                ctx.add_subdomain(name, source="zone_transfer")
            ctx.add_finding(Finding(
                technique=NAME, title=f"Zone transfer (AXFR) succeeded against {ns}",
                severity="high", url=ns,
                evidence=f"{len(names)} records disclosed — nameserver allows unauthenticated zone transfer",
            ))

    return {
        "technique": NAME,
        "tool_used": tool,
        "nameservers_tried": nameservers,
        "succeeded_against": list(results.keys()),
        "records_by_ns": results,
    }
