## whois_lookup.py — technique #6: WHOIS / RDAP
#
# RDAP (structured JSON over HTTPS, via rdap.org's bootstrap redirector) is the
# primary method — no external tool, no dependency beyond requests, and it's the
# modern replacement for scraping raw WHOIS text. The `whois` binary is a fallback,
# and a hand-rolled RFC 3912 socket client (IANA-bootstrap referral) is the
# always-available Python fallback-of-the-fallback — simple enough to not need a
# `python-whois` dependency. See reconnaissance/tools.md technique 6.

from __future__ import annotations

import socket
from typing import Any, Dict, Optional

import requests

from ..._config import log
from ..context import DnsReconContext

NAME = "whois_lookup"
PASSIVE = True
DEPENDS_ON: list = []
TOOLS = ["whois"]

RDAP_TIMEOUT = 15
WHOIS_SOCKET_TIMEOUT = 10


def _via_rdap(ctx: DnsReconContext, domain: str) -> Optional[Dict[str, Any]]:
    try:
        ctx.record_query()
        resp = requests.get(f"https://rdap.org/domain/{domain}", timeout=RDAP_TIMEOUT, allow_redirects=True)
        if resp.status_code != 200:
            return None
        data = resp.json()
        registrar = None
        for entity in data.get("entities", []):
            if "registrar" in entity.get("roles", []):
                for vcard_item in (entity.get("vcardArray") or [None, []])[1]:
                    if vcard_item[0] == "fn":
                        registrar = vcard_item[3]
        return {
            "source": "rdap",
            "registrar": registrar,
            "status": data.get("status", []),
            "nameservers": [ns.get("ldhName", "").rstrip(".").lower() for ns in data.get("nameservers", [])],
            "events": [{"action": e.get("eventAction"), "date": e.get("eventDate")} for e in data.get("events", [])],
        }
    except (requests.RequestException, ValueError) as e:
        log.debug(f"  RDAP lookup failed: {e}")
        return None


def _via_whois_socket(ctx: DnsReconContext, domain: str) -> Optional[Dict[str, Any]]:
    """RFC 3912: query whois.iana.org for the TLD's authoritative WHOIS server, then
    query that server directly on TCP/43."""
    try:
        tld = domain.rsplit(".", 1)[-1]
        referral_text = _whois_query(ctx, "whois.iana.org", tld)
        server = None
        for line in referral_text.splitlines():
            if line.lower().startswith("whois:"):
                server = line.split(":", 1)[1].strip()
                break
        if not server:
            return None
        raw = _whois_query(ctx, server, domain)
        return {"source": "whois_socket", "server": server, "raw": raw[:5000]}
    except Exception as e:
        log.debug(f"  WHOIS socket lookup failed: {e}")
        return None


def _whois_query(ctx: DnsReconContext, server: str, query: str) -> str:
    ctx.record_query()
    with socket.create_connection((server, 43), timeout=WHOIS_SOCKET_TIMEOUT) as sock:
        sock.sendall((query + "\r\n").encode("utf-8"))
        chunks = []
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                break
            chunks.append(chunk)
        return b"".join(chunks).decode("utf-8", errors="replace")


def run(ctx: DnsReconContext) -> Dict[str, Any]:
    domain = ctx.target
    tool = ctx.registry.choose(NAME)

    whois_data = _via_rdap(ctx, domain)
    method = "rdap"

    if whois_data is None and tool == "whois":
        tr = ctx.registry.run(tool, [domain], timeout=15)
        if tr.ok and tr.stdout:
            whois_data = {"source": "whois_binary", "raw": tr.stdout[:5000]}
            method = "whois_binary"

    if whois_data is None:
        whois_data = _via_whois_socket(ctx, domain)
        method = "whois_socket"

    ctx.profile.whois = whois_data or {}

    return {
        "technique": NAME,
        "tool_used": tool,
        "method": method,
        "whois": whois_data or {},
        "found": whois_data is not None,
    }
