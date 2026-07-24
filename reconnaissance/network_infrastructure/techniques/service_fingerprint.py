## service_fingerprint.py — technique #4: service/version fingerprint
#
# Runs only against ports port_scan_tcp already found open — no point banner-grabbing a
# closed port. Primary tool nmap -sV (its probe-and-signature-match database is far
# richer than anything worth hand-rolling here). The Python fallback does a raw banner
# read for banner-announcing services (SSH/FTP/SMTP/...) and a raw HTTP HEAD for the
# web-flavored ports in _patterns.WEB_PORTS, then regex-matches the text against
# SERVICE_BANNER_PATTERNS. See reconnaissance/tools.md technique 4.

from __future__ import annotations

import re
import socket
import ssl
from typing import Any, Dict, List, Optional

from ..._config import RECON_PORT_SCAN_TIMEOUT, log
from .._patterns import SERVICE_BANNER_PATTERNS, TLS_LIKELY_PORTS, WEB_PORTS
from ..context import NetworkReconContext
from ..models import PortResult

NAME = "service_fingerprint"
PASSIVE = False
DEPENDS_ON = ["port_scan_tcp"]
TOOLS = ["nmap"]

_NMAP_LINE_RE = re.compile(r"^(\d+)/tcp\s+open\s+(\S+)(?:\s+(.*))?$", re.MULTILINE)


def _via_nmap(ctx: NetworkReconContext, ip: str, ports: List[int]) -> Dict[int, Dict[str, str]]:
    port_arg = ",".join(str(p) for p in ports)
    tr = ctx.registry.run("nmap", ["-Pn", "-sV", "-T4", "-p", port_arg, ip], timeout=180)
    ctx.record_probe()
    out: Dict[int, Dict[str, str]] = {}
    if not tr.ok or not tr.stdout:
        return out
    for match in _NMAP_LINE_RE.finditer(tr.stdout):
        port, service, version = match.groups()
        out[int(port)] = {"service": service, "version": (version or "").strip()}
    return out


def _http_head_probe(ip: str, port: int, host: str, timeout: float) -> str:
    use_tls = port in TLS_LIKELY_PORTS
    raw = f"HEAD / HTTP/1.0\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode()
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((ip, port))
        if use_tls:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            sock = context.wrap_socket(sock, server_hostname=host)
        sock.sendall(raw)
        data = sock.recv(2048)
        return data.decode("utf-8", errors="replace")
    except Exception as e:
        log.debug(f"  HTTP HEAD probe failed on {ip}:{port}: {e}")
        return ""
    finally:
        sock.close()


def _raw_banner_probe(ip: str, port: int, timeout: float) -> str:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((ip, port))
        try:
            data = sock.recv(512)
        except socket.timeout:
            data = b""
        if not data:
            # Some services (HTTP-like, or ones that wait for the client to speak
            # first) never volunteer a banner — nudge with a newline and try once more.
            try:
                sock.sendall(b"\r\n")
                data = sock.recv(512)
            except Exception:
                data = b""
        return data.decode("utf-8", errors="replace")
    except Exception as e:
        log.debug(f"  Banner probe failed on {ip}:{port}: {e}")
        return ""
    finally:
        sock.close()


def _match_banner(banner: str) -> Dict[str, str]:
    for pattern, service in SERVICE_BANNER_PATTERNS:
        m = pattern.search(banner)
        if m:
            version = m.group(1).strip() if m.groups() else ""
            return {"service": service, "version": version}
    return {"service": "", "version": ""}


def _python_fingerprint(ctx: NetworkReconContext, ip: str, ports: List[int]) -> Dict[int, Dict[str, str]]:
    out: Dict[int, Dict[str, str]] = {}
    for port in ports:
        ctx.record_probe()
        banner = _http_head_probe(ip, port, ctx.target, RECON_PORT_SCAN_TIMEOUT) if port in WEB_PORTS else _raw_banner_probe(ip, port, RECON_PORT_SCAN_TIMEOUT)
        info = _match_banner(banner)
        info["banner"] = banner[:300]
        out[port] = info
    return out


def run(ctx: NetworkReconContext) -> Dict[str, Any]:
    ips = ctx.scoped_ips()
    open_ports = [p.port for p in ctx.get_ports("tcp", "open")]
    if not ips or not open_ports:
        return {"technique": NAME, "skipped": "no in-scope IP or no open TCP ports found"}
    ip = ips[0]

    tool = ctx.registry.choose(NAME)
    per_port: Dict[int, Dict[str, str]] = {}
    if tool == "nmap":
        per_port = _via_nmap(ctx, ip, open_ports)

    missing = [p for p in open_ports if p not in per_port or not per_port[p].get("service")]
    if missing:
        fallback_info = _python_fingerprint(ctx, ip, missing)
        for port, info in fallback_info.items():
            per_port.setdefault(port, {}).update({k: v for k, v in info.items() if v})
        if not tool:
            tool = None

    for port, info in per_port.items():
        ctx.add_port(PortResult(
            port=port, protocol="tcp", state="open",
            service=info.get("service", ""), version=info.get("version", ""),
            banner=info.get("banner", ""),
        ))

    return {
        "technique": NAME,
        "tool_used": tool or "python-banner-grab",
        "ip": ip,
        "services": {str(p): info for p, info in per_port.items()},
    }
