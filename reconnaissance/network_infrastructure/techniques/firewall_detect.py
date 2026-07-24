## firewall_detect.py — technique #9: firewall / IDS detection
#
# A real ACK-scan-based filtering profile (nmap -sA) needs raw-socket privileges. The
# Python fallback doesn't try to replicate that — it doesn't need to: port_scan_tcp's
# plain TCP-connect scan already distinguishes "closed" (RST/ECONNREFUSED) from
# "filtered" (silent timeout) per port, which is exactly the signal firewall detection
# needs. This technique is a zero-new-probes summary of that already-collected data. See
# reconnaissance/tools.md technique 9.

from __future__ import annotations

from typing import Any, Dict

from ...models import Finding
from ..context import NetworkReconContext

NAME = "firewall_detect"
PASSIVE = False
DEPENDS_ON = ["port_scan_tcp"]
TOOLS = ["nmap"]

_ACK_LINE_MARKERS = ("unfiltered", "filtered")


def _via_nmap_ack(ctx: NetworkReconContext, ip: str) -> Dict[str, int]:
    tr = ctx.registry.run("nmap", ["-Pn", "-sA", "-T4", ip], timeout=120)
    ctx.record_probe()
    counts = {"unfiltered": 0, "filtered": 0}
    if tr.ok and tr.stdout:
        for line in tr.stdout.splitlines():
            for marker in _ACK_LINE_MARKERS:
                if f" {marker}" in line or line.strip().endswith(marker):
                    counts[marker] += 1
    return counts


def _summarize_connect_scan(ctx: NetworkReconContext) -> Dict[str, Any]:
    ports = ctx.get_ports("tcp")
    open_n = sum(1 for p in ports if p.state == "open")
    closed_n = sum(1 for p in ports if p.state == "closed")
    filtered_n = sum(1 for p in ports if p.state == "filtered")
    total = len(ports)

    if total == 0:
        profile = "unknown (no port_scan_tcp data available)"
    elif filtered_n == total:
        profile = "likely fully firewalled (every probed port silently dropped)"
    elif filtered_n > 0 and (open_n + closed_n) > 0:
        profile = "likely stateful firewall present (mix of responsive and silently-dropped ports)"
    elif closed_n > 0 and filtered_n == 0:
        profile = "no filtering detected (closed ports actively refuse, as expected without a firewall)"
    else:
        profile = "inconclusive"

    return {"open": open_n, "closed": closed_n, "filtered": filtered_n, "total": total, "profile": profile}


def run(ctx: NetworkReconContext) -> Dict[str, Any]:
    ips = ctx.scoped_ips()
    if not ips:
        return {"technique": NAME, "skipped": "no in-scope IP resolved for target"}
    ip = ips[0]

    tool = ctx.registry.choose(NAME)
    ack_counts = _via_nmap_ack(ctx, ip) if tool == "nmap" else {}
    connect_summary = _summarize_connect_scan(ctx)

    ctx.profile.firewall_profile = connect_summary["profile"]
    if "likely" in connect_summary["profile"] and "no filtering" not in connect_summary["profile"]:
        ctx.add_finding(Finding(
            technique=NAME, title=f"Filtering profile: {connect_summary['profile']}", severity="info",
            url=ctx.target, evidence=str(connect_summary),
        ))

    ack_scan_useful = bool(ack_counts.get("unfiltered") or ack_counts.get("filtered"))
    return {
        "technique": NAME,
        "tool_used": tool if ack_scan_useful else None,
        "ip": ip,
        "ack_scan_counts": ack_counts,
        "connect_scan_summary": connect_summary,
        "firewall_profile": connect_summary["profile"],
    }
