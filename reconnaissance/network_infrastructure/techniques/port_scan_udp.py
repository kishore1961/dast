## port_scan_udp.py — technique #3: UDP port scanning
#
# UDP scanning has an inherent ambiguity no scanner escapes: a non-response can mean
# "open, and the service silently discards unexpected input" or "filtered by a
# firewall" — both look identical from the outside without a service-specific probe
# that gets a reply. nmap -sU is the primary (it ships per-service probe payloads for
# the well-known ports); the Python fallback only distinguishes closed (an explicit
# ICMP port-unreachable, delivered as ECONNREFUSED on a *connected* UDP socket on
# Linux — no raw socket/root needed for this specific signal) from the closed/filtered
# "open|filtered" case, exactly like nmap itself reports it. See reconnaissance/tools.md
# technique 3.

from __future__ import annotations

import concurrent.futures
import re
import socket
from typing import Any, Dict, List

from ..._config import RECON_PORT_SCAN_CONCURRENCY, RECON_PORT_SCAN_TIMEOUT, log
from .._patterns import COMMON_UDP_PORTS
from ..context import NetworkReconContext
from ..models import PortResult

NAME = "port_scan_udp"
PASSIVE = False
DEPENDS_ON: list = []
TOOLS = ["nmap"]

_NMAP_LINE_RE = re.compile(r"^(\d+)/udp\s+(open|closed|filtered|open\|filtered)\s+(\S+)", re.MULTILINE)

# A DNS query for port 53 gets an actual reply from most resolvers; everything else
# gets a generic empty-ish probe. This is a deliberately small, best-effort probe set —
# nmap's per-service payload library is far larger; that's exactly why it's the primary.
_DNS_PROBE = bytes.fromhex(
    "0000010000010000000000000000010001"  # minimal malformed-but-parseable DNS header, empty question
)


def _via_nmap(ctx: NetworkReconContext, ip: str, ports: List[int]) -> List[PortResult]:
    port_arg = ",".join(str(p) for p in ports)
    tr = ctx.registry.run("nmap", ["-Pn", "-sU", "-T4", "-v", "-p", port_arg, ip], timeout=180)
    ctx.record_probe()
    if not tr.ok or not tr.stdout:
        return []
    results = []
    for match in _NMAP_LINE_RE.finditer(tr.stdout):
        port, state, service = match.groups()
        results.append(PortResult(port=int(port), protocol="udp", state=state, service=service if service != "unknown" else ""))
    return results


def _classify_udp(ip: str, port: int, timeout: float) -> str:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.connect((ip, port))
        probe = _DNS_PROBE if port == 53 else b"\x00"
        sock.send(probe)
        sock.recv(512)
        return "open"
    except socket.timeout:
        return "open|filtered"
    except ConnectionRefusedError:
        return "closed"
    except OSError as e:
        if getattr(e, "errno", None) == 111:  # ECONNREFUSED on platforms that don't raise the subclass directly
            return "closed"
        return "open|filtered"
    finally:
        sock.close()


def _python_udp_scan(ctx: NetworkReconContext, ip: str, ports: List[int]) -> List[PortResult]:
    results: List[PortResult] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(RECON_PORT_SCAN_CONCURRENCY, len(ports) or 1)) as pool:
        future_to_port = {
            pool.submit(_classify_udp, ip, port, RECON_PORT_SCAN_TIMEOUT): port for port in ports
        }
        for future in concurrent.futures.as_completed(future_to_port):
            port = future_to_port[future]
            ctx.record_probe()
            try:
                state = future.result()
            except Exception as e:
                log.debug(f"  UDP port {port} probe raised: {e}")
                state = "open|filtered"
            results.append(PortResult(port=port, protocol="udp", state=state))
    return results


def run(ctx: NetworkReconContext) -> Dict[str, Any]:
    ips = ctx.scoped_ips()
    if not ips:
        return {"technique": NAME, "skipped": "no in-scope IP resolved for target"}
    ip = ips[0]
    ports = COMMON_UDP_PORTS

    tool = ctx.registry.choose(NAME)
    results: List[PortResult] = []
    if tool == "nmap":
        results = _via_nmap(ctx, ip, ports)

    if not results:
        tool = None
        results = _python_udp_scan(ctx, ip, ports)

    for r in results:
        ctx.add_port(r)

    return {
        "technique": NAME,
        "tool_used": tool or "python-connected-udp-scan",
        "ip": ip,
        "ports_scanned": len(ports),
        "open_ports": sorted(r.port for r in results if r.state == "open"),
        "results": [r.to_dict() for r in results],
        "note": "UDP 'open|filtered' is an inherent scanning ambiguity, not a bug — a silent service and a silently-dropping firewall look identical from outside.",
    }
