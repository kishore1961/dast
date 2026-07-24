## os_fingerprint.py — technique #5: OS fingerprinting
#
# nmap -O (its TCP/IP stack fingerprint database is the real thing) needs raw-socket
# privileges most environments won't grant this process — when it's unavailable or
# fails, the Python fallback shells out to the system `ping` binary (present on
# essentially every Linux box, and unlike raw ICMP sockets, the *caller* needs no
# special privilege — the ping binary itself already has cap_net_raw/setuid) and
# buckets the reply's TTL against _patterns.TTL_OS_SIGNATURES. This is a coarse
# heuristic — os_confidence is always reported as "heuristic" for this path, never
# claimed as authoritative. See reconnaissance/tools.md technique 5.

from __future__ import annotations

import re
import subprocess
from typing import Any, Dict, Optional

from ..._config import RECON_PORT_SCAN_TIMEOUT, log
from .._patterns import TTL_OS_SIGNATURES
from ..context import NetworkReconContext

NAME = "os_fingerprint"
PASSIVE = False
DEPENDS_ON: list = []
TOOLS = ["nmap"]

_TTL_RE = re.compile(r"ttl[=:](\d+)", re.IGNORECASE)
_NMAP_OS_RE = re.compile(r"(?:OS details|Aggressive OS guesses):\s*(.+)")


def _via_nmap(ctx: NetworkReconContext, ip: str) -> Optional[str]:
    tr = ctx.registry.run("nmap", ["-Pn", "-O", ip], timeout=90)
    ctx.record_probe()
    if not tr.ok or not tr.stdout:
        return None
    m = _NMAP_OS_RE.search(tr.stdout)
    return m.group(1).strip() if m else None


def _bucket_ttl(ttl: int) -> str:
    for (lo, hi), label in TTL_OS_SIGNATURES:
        if lo <= ttl <= hi:
            return label
    return "unknown"


def _via_ping(ctx: NetworkReconContext, ip: str) -> Dict[str, Any]:
    ctx.record_probe()
    wait_secs = max(1, int(RECON_PORT_SCAN_TIMEOUT * 2))
    try:
        proc = subprocess.run(
            ["ping", "-c", "1", "-W", str(wait_secs), ip],
            capture_output=True, text=True, timeout=wait_secs + 3,
        )
    except FileNotFoundError:
        return {"testable": False, "reason": "system 'ping' binary not found"}
    except subprocess.TimeoutExpired:
        return {"testable": False, "reason": "ping timed out"}
    except Exception as e:
        return {"testable": False, "reason": str(e)}

    m = _TTL_RE.search(proc.stdout)
    if not m:
        return {"testable": False, "reason": "host did not reply to ping (ICMP may be filtered)"}
    ttl = int(m.group(1))
    return {"testable": True, "ttl": ttl, "os_guess": _bucket_ttl(ttl)}


def run(ctx: NetworkReconContext) -> Dict[str, Any]:
    ips = ctx.scoped_ips()
    if not ips:
        return {"technique": NAME, "skipped": "no in-scope IP resolved for target"}
    ip = ips[0]

    tool = ctx.registry.choose(NAME)
    nmap_guess = _via_nmap(ctx, ip) if tool == "nmap" else None

    if nmap_guess:
        ctx.profile.os_guess = nmap_guess
        ctx.profile.os_confidence = "tool"
        return {"technique": NAME, "tool_used": "nmap", "ip": ip, "os_guess": nmap_guess, "confidence": "tool"}

    ping_result = _via_ping(ctx, ip)
    if ping_result.get("testable"):
        ctx.profile.os_guess = ping_result["os_guess"]
        ctx.profile.os_confidence = "heuristic"
        return {
            "technique": NAME, "tool_used": "ping-ttl-heuristic", "ip": ip,
            "ttl": ping_result["ttl"], "os_guess": ping_result["os_guess"],
            "confidence": "heuristic",
        }

    log.debug(f"  OS fingerprint untestable for {ip}: {ping_result.get('reason')}")
    return {
        "technique": NAME, "tool_used": None, "ip": ip,
        "testable": False, "reason": ping_result.get("reason", "unknown"),
    }
