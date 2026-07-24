## traceroute.py — technique #6: traceroute / topology
#
# Primary/Alt are the system `traceroute`/`mtr` binaries — both ship
# raw-socket/ICMP capability already (setuid or Linux capabilities), so shelling out
# to them needs no special privilege from this process. The Python fallback attempts
# an *unprivileged* ICMP traceroute via a SOCK_DGRAM ICMP socket (Linux's "ping
# socket" — works without root only when net.ipv4.ping_group_range covers the
# running user/group, which is not guaranteed, especially in containers). Rather than
# silently returning an empty hop list when that's unavailable, this reports
# testable=False with the reason — the same honesty convention
# certificates_identity/tls_weakness.py established for its protocol_downgrade_testable
# field. See reconnaissance/tools.md technique 6.

from __future__ import annotations

import os
import re
import socket
import struct
import time
from typing import Any, Dict, List, Optional

from ..._config import RECON_TRACEROUTE_MAX_HOPS, RECON_TRACEROUTE_TIMEOUT, log
from ..context import NetworkReconContext

NAME = "traceroute"
PASSIVE = False
DEPENDS_ON: list = []
TOOLS = ["traceroute", "mtr"]

_TRACEROUTE_HOP_RE = re.compile(r"^\s*(\d+)\s+(?:(\S+)\s+\(([\d.]+)\)|\*)", re.MULTILINE)
_MTR_HOP_RE = re.compile(r"^\s*(\d+)\.\|--\s+(\S+)", re.MULTILINE)


def _via_traceroute(ctx: NetworkReconContext, ip: str) -> Optional[List[Dict[str, Any]]]:
    tr = ctx.registry.run(
        "traceroute", ["-m", str(RECON_TRACEROUTE_MAX_HOPS), "-w", str(int(RECON_TRACEROUTE_TIMEOUT)), ip],
        timeout=RECON_TRACEROUTE_MAX_HOPS * RECON_TRACEROUTE_TIMEOUT + 10,
    )
    ctx.record_probe()
    if not tr.ok and not tr.stdout:
        return None
    hops = []
    for match in _TRACEROUTE_HOP_RE.finditer(tr.stdout or ""):
        hop_num, host, hop_ip = match.groups()
        hops.append({"hop": int(hop_num), "ip": hop_ip, "host": host})
    return hops or None


def _via_mtr(ctx: NetworkReconContext, ip: str) -> Optional[List[Dict[str, Any]]]:
    tr = ctx.registry.run("mtr", ["-r", "-c", "1", "-n", ip], timeout=RECON_TRACEROUTE_TIMEOUT * 30 + 10)
    ctx.record_probe()
    if not tr.ok or not tr.stdout:
        return None
    hops = []
    for match in _MTR_HOP_RE.finditer(tr.stdout):
        hop_num, hop_ip = match.groups()
        hops.append({"hop": int(hop_num), "ip": hop_ip, "host": None})
    return hops or None


def _checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = sum((data[i] << 8) + data[i + 1] for i in range(0, len(data), 2))
    total = (total >> 16) + (total & 0xFFFF)
    total += total >> 16
    return ~total & 0xFFFF


def _build_icmp_echo(identifier: int, seq: int) -> bytes:
    header = struct.pack("!BBHHH", 8, 0, 0, identifier, seq)
    payload = b"reconping"
    chksum = _checksum(header + payload)
    header = struct.pack("!BBHHH", 8, 0, chksum, identifier, seq)
    return header + payload


def _python_traceroute(ctx: NetworkReconContext, ip: str) -> Dict[str, Any]:
    identifier = os.getpid() & 0xFFFF
    hops: List[Dict[str, Any]] = []
    for ttl in range(1, RECON_TRACEROUTE_MAX_HOPS + 1):
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP)
        except PermissionError:
            return {
                "testable": False,
                "reason": "no permission to open an unprivileged ICMP socket (net.ipv4.ping_group_range "
                          "not configured for this user/group) — install the `traceroute` or `mtr` binary "
                          "for real results",
                "hops": hops,
            }
        except OSError as e:
            return {"testable": False, "reason": str(e), "hops": hops}

        try:
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, ttl)
            sock.settimeout(RECON_TRACEROUTE_TIMEOUT)
            packet = _build_icmp_echo(identifier, ttl)
            ctx.record_probe()
            start = time.time()
            sock.sendto(packet, (ip, 0))
            try:
                _, addr = sock.recvfrom(512)
                rtt_ms = round((time.time() - start) * 1000, 1)
                hop_ip = addr[0]
                hops.append({"hop": ttl, "ip": hop_ip, "rtt_ms": rtt_ms})
                if hop_ip == ip:
                    return {"testable": True, "reached": True, "hops": hops}
            except socket.timeout:
                hops.append({"hop": ttl, "ip": None, "rtt_ms": None})
        except Exception as e:
            log.debug(f"  traceroute hop {ttl} failed: {e}")
            hops.append({"hop": ttl, "ip": None, "rtt_ms": None})
        finally:
            sock.close()

    return {"testable": True, "reached": False, "hops": hops}


def run(ctx: NetworkReconContext) -> Dict[str, Any]:
    ips = ctx.scoped_ips()
    if not ips:
        return {"technique": NAME, "skipped": "no in-scope IP resolved for target"}
    ip = ips[0]

    tool = ctx.registry.choose(NAME)
    hops = None
    if tool == "traceroute":
        hops = _via_traceroute(ctx, ip)
    elif tool == "mtr":
        hops = _via_mtr(ctx, ip)

    if hops is not None:
        return {"technique": NAME, "tool_used": tool, "ip": ip, "hop_count": len(hops), "hops": hops}

    fallback = _python_traceroute(ctx, ip)
    return {
        "technique": NAME,
        "tool_used": None if not fallback.get("testable") else "python-unprivileged-icmp",
        "ip": ip,
        **fallback,
    }
