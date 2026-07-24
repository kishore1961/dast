## exposure_search.py — technique #11: Shodan/Censys/ZoomEye passive lookups
#
# Both providers' REST APIs are called directly via `requests` — no `shodan`/`censys`
# SDK dependency needed, matching how domain_dns/whois_lookup.py hand-rolls RDAP rather
# than pulling in a WHOIS library. Entirely optional and skipped gracefully (not an
# error) when no key is configured, the same convention
# RECON_SECURITYTRAILS_API_KEY established for domain_dns's passive-DNS source. No
# ZoomEye implementation this pass — it has no free/keyless tier worth building
# against; Shodan + Censys cover the same "internet-wide scan database" purpose. See
# reconnaissance/tools.md technique 11.

from __future__ import annotations

from typing import Any, Dict, Optional

import requests

from ..._config import RECON_CENSYS_API_ID, RECON_CENSYS_API_SECRET, RECON_SHODAN_API_KEY, log
from ..context import NetworkReconContext

NAME = "exposure_search"
PASSIVE = True
DEPENDS_ON: list = []
TOOLS = ["shodan_api", "censys_api"]

_TIMEOUT = 15


def _via_shodan(ctx: NetworkReconContext, ip: str) -> Optional[Dict[str, Any]]:
    try:
        ctx.record_probe()
        resp = requests.get(
            f"https://api.shodan.io/shodan/host/{ip}",
            params={"key": RECON_SHODAN_API_KEY}, timeout=_TIMEOUT,
        )
        if resp.status_code != 200:
            return None
        data = resp.json()
        return {
            "source": "shodan",
            "org": data.get("org"),
            "os": data.get("os"),
            "ports": data.get("ports", []),
            "hostnames": data.get("hostnames", []),
            "vulns": sorted(data.get("vulns", [])) if data.get("vulns") else [],
        }
    except (requests.RequestException, ValueError) as e:
        log.debug(f"  Shodan lookup failed: {e}")
        return None


def _via_censys(ctx: NetworkReconContext, ip: str) -> Optional[Dict[str, Any]]:
    try:
        ctx.record_probe()
        resp = requests.get(
            f"https://search.censys.io/api/v2/hosts/{ip}",
            auth=(RECON_CENSYS_API_ID, RECON_CENSYS_API_SECRET), timeout=_TIMEOUT,
        )
        if resp.status_code != 200:
            return None
        result = resp.json().get("result", {})
        services = result.get("services", [])
        return {
            "source": "censys",
            "autonomous_system": result.get("autonomous_system", {}),
            "services": [{"port": s.get("port"), "service_name": s.get("service_name")} for s in services],
        }
    except (requests.RequestException, ValueError) as e:
        log.debug(f"  Censys lookup failed: {e}")
        return None


def run(ctx: NetworkReconContext) -> Dict[str, Any]:
    ips = ctx.scoped_ips()
    if not ips:
        return {"technique": NAME, "skipped": "no in-scope IP resolved for target"}
    ip = ips[0]

    tool = ctx.registry.choose(NAME)
    if tool is None:
        return {
            "technique": NAME, "ip": ip, "found": False,
            "skipped": "no Shodan/Censys API key configured (RECON_SHODAN_API_KEY or "
                       "RECON_CENSYS_API_ID+RECON_CENSYS_API_SECRET) — set one to enable this technique",
        }

    data = _via_shodan(ctx, ip) if tool == "shodan_api" else _via_censys(ctx, ip)
    if data:
        ctx.profile.exposure = data

    return {"technique": NAME, "tool_used": tool, "ip": ip, "exposure": data or {}, "found": data is not None}
