## subdomain_enum_passive.py — technique #1: passive subdomain enumeration
#
# crt.sh (Certificate Transparency logs) is the primary source and needs no external
# tool at all — see reconnaissance/tools.md technique 1. subfinder supplements it.
# "Historical / passive DNS" (the README's 12th technique row) is folded in here as an
# optional, API-key-gated extra source rather than a separate module — SecurityTrails/
# PassiveTotal/DNSDB all require paid registration, so this is best-effort and skipped
# gracefully when RECON_SECURITYTRAILS_API_KEY isn't set.

from __future__ import annotations

from typing import Any, Dict, List

import requests

from ..._config import RECON_SECURITYTRAILS_API_KEY, log
from ..context import DnsReconContext

NAME = "subdomain_enum_passive"
PASSIVE = True
DEPENDS_ON: list = []
TOOLS = ["subfinder"]

CRTSH_TIMEOUT = 45  # crt.sh's Postgres backend can be slow on large/high-traffic domains
# (confirmed: a naive 15s timeout dropped every result for wikipedia.org during testing)


def _from_crtsh(domain: str) -> List[str]:
    names: set = set()
    try:
        resp = requests.get(
            "https://crt.sh/", params={"q": f"%.{domain}", "output": "json"},
            timeout=CRTSH_TIMEOUT,
        )
        if resp.status_code != 200:
            return []
        for entry in resp.json():
            for raw in (entry.get("name_value") or "").split("\n"):
                name = raw.strip().lower().lstrip("*.")
                if name.endswith(domain):
                    names.add(name)
    except (requests.RequestException, ValueError) as e:
        log.debug(f"  crt.sh lookup failed: {e}")
    return sorted(names)


def _from_securitytrails(domain: str) -> List[str]:
    if not RECON_SECURITYTRAILS_API_KEY:
        return []
    try:
        resp = requests.get(
            f"https://api.securitytrails.com/v1/domain/{domain}/subdomains",
            headers={"APIKEY": RECON_SECURITYTRAILS_API_KEY}, timeout=15,
        )
        if resp.status_code != 200:
            return []
        data = resp.json()
        return sorted(f"{sub}.{domain}" for sub in data.get("subdomains", []))
    except (requests.RequestException, ValueError) as e:
        log.debug(f"  SecurityTrails lookup failed: {e}")
        return []


def run(ctx: DnsReconContext) -> Dict[str, Any]:
    result: Dict[str, Any] = {"technique": NAME}
    domain = ctx.target

    crtsh_names = _from_crtsh(domain)
    for name in crtsh_names:
        ctx.add_subdomain(name, source="crt.sh")

    tool = ctx.registry.choose(NAME)
    subfinder_names: List[str] = []
    if tool == "subfinder":
        tr = ctx.registry.run(tool, ["-d", domain, "-silent"], timeout=60, parse="lines")
        if tr.ok:
            subfinder_names = [n.strip().lower() for n in (tr.parsed or []) if n.strip()]
            for name in subfinder_names:
                ctx.add_subdomain(name, source="subfinder")

    securitytrails_names = _from_securitytrails(domain)
    for name in securitytrails_names:
        ctx.add_subdomain(name, source="historical_dns")

    result.update({
        "tool_used": tool,
        "crtsh_count": len(crtsh_names),
        "subfinder_count": len(subfinder_names),
        "historical_dns_count": len(securitytrails_names),
        "subdomains": sorted(set(crtsh_names) | set(subfinder_names) | set(securitytrails_names)),
    })
    return result
