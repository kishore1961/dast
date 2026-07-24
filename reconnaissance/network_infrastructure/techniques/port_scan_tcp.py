## port_scan_tcp.py — technique #2: TCP port scanning
#
# The core "what's exposed" step. Primary tool nmap (a plain -sT connect scan — no raw
# sockets needed, works unprivileged); naabu/masscan as alternatives. The Python
# fallback is a threaded socket.connect_ex sweep over the bundled top-N TCP port list
# (_patterns.TOP_100_TCP_PORTS), classifying each port open/closed/filtered from the
# connect_ex return code / exception — the same signal a "TCP connect scan" has always
# used, no privileges required. See reconnaissance/tools.md technique 2.

from __future__ import annotations

import concurrent.futures
import errno
import re
import socket
from typing import Any, Dict, List

from ..._config import RECON_PORT_SCAN_CONCURRENCY, RECON_PORT_SCAN_TIMEOUT, RECON_PORT_TOP_N, log
from .._patterns import TOP_100_TCP_PORTS
from ..context import NetworkReconContext
from ..models import PortResult

NAME = "port_scan_tcp"
PASSIVE = False
DEPENDS_ON: list = []
TOOLS = ["nmap", "naabu", "masscan"]

_NMAP_LINE_RE = re.compile(r"^(\d+)/tcp\s+(open|closed|filtered)\s+(\S+)", re.MULTILINE)
_NAABU_LINE_RE = re.compile(r":(\d+)\s*$")


def _ports_to_scan() -> List[int]:
    n = max(1, min(RECON_PORT_TOP_N, len(TOP_100_TCP_PORTS)))
    return TOP_100_TCP_PORTS[:n]


def _via_nmap(ctx: NetworkReconContext, ip: str, ports: List[int]) -> List[PortResult]:
    port_arg = ",".join(str(p) for p in ports)
    tr = ctx.registry.run("nmap", ["-Pn", "-sT", "-T4", "-v", "-p", port_arg, ip], timeout=120)
    ctx.record_probe()
    if not tr.ok or not tr.stdout:
        return []
    results = []
    for match in _NMAP_LINE_RE.finditer(tr.stdout):
        port, state, service = match.groups()
        results.append(PortResult(port=int(port), protocol="tcp", state=state, service=service if service != "unknown" else ""))
    return results


def _via_naabu(ctx: NetworkReconContext, ip: str, ports: List[int]) -> List[PortResult]:
    port_arg = ",".join(str(p) for p in ports)
    tr = ctx.registry.run("naabu", ["-host", ip, "-p", port_arg, "-silent"], timeout=90, parse="lines")
    ctx.record_probe()
    if not tr.ok or not tr.parsed:
        return []
    results = []
    for line in tr.parsed:
        m = _NAABU_LINE_RE.search(line.strip())
        if m:
            results.append(PortResult(port=int(m.group(1)), protocol="tcp", state="open"))
    return results


def _via_masscan(ctx: NetworkReconContext, ip: str, ports: List[int]) -> List[PortResult]:
    port_arg = ",".join(str(p) for p in ports)
    tr = ctx.registry.run("masscan", [ip, f"-p{port_arg}", "--rate", "1000"], timeout=90)
    ctx.record_probe()
    if not tr.ok or not tr.stdout:
        return []
    results = []
    for line in tr.stdout.splitlines():
        m = re.search(r"open port (\d+)/tcp", line)
        if m:
            results.append(PortResult(port=int(m.group(1)), protocol="tcp", state="open"))
    return results


def _classify_connect(ip: str, port: int, timeout: float) -> str:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        result = sock.connect_ex((ip, port))
        if result == 0:
            return "open"
        if result == errno.ECONNREFUSED:
            return "closed"
        return "filtered"
    except socket.timeout:
        return "filtered"
    except OSError:
        return "filtered"
    finally:
        sock.close()


def _python_connect_scan(ctx: NetworkReconContext, ip: str, ports: List[int]) -> List[PortResult]:
    results: List[PortResult] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=RECON_PORT_SCAN_CONCURRENCY) as pool:
        future_to_port = {
            pool.submit(_classify_connect, ip, port, RECON_PORT_SCAN_TIMEOUT): port for port in ports
        }
        for future in concurrent.futures.as_completed(future_to_port):
            port = future_to_port[future]
            ctx.record_probe()
            try:
                state = future.result()
            except Exception as e:
                log.debug(f"  port {port} probe raised: {e}")
                state = "filtered"
            results.append(PortResult(port=port, protocol="tcp", state=state))
    return results


def run(ctx: NetworkReconContext) -> Dict[str, Any]:
    ips = ctx.scoped_ips()
    if not ips:
        return {"technique": NAME, "skipped": "no in-scope IP resolved for target"}
    ip = ips[0]  # the target's primary resolved IP; see context.py's scoped_ips() note
    ports = _ports_to_scan()

    tool = ctx.registry.choose(NAME)
    results: List[PortResult] = []
    if tool == "nmap":
        results = _via_nmap(ctx, ip, ports)
    elif tool == "naabu":
        results = _via_naabu(ctx, ip, ports)
    elif tool == "masscan":
        results = _via_masscan(ctx, ip, ports)

    if not results:
        tool = None
        results = _python_connect_scan(ctx, ip, ports)

    for r in results:
        ctx.add_port(r)

    open_ports = sorted(r.port for r in results if r.state == "open")
    return {
        "technique": NAME,
        "tool_used": tool or "python-connect-scan",
        "ip": ip,
        "ports_scanned": len(ports),
        "open_ports": open_ports,
        "results": [r.to_dict() for r in results],
    }
