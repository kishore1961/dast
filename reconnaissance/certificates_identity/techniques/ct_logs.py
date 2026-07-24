## ct_logs.py — technique #1: CT log mining (+ wildcard analysis)
#
# crt.sh is the primary source and needs no external tool at all — see
# reconnaissance/tools.md technique 1. certspotter supplements it (though its free,
# keyless response only includes dns_names + validity dates, not issuer/serial —
# confirmed empirically; crt.sh remains the fuller source). Wildcard analysis is
# folded in here since it's pure analysis of the CT records this technique already
# fetched, no separate fetch needed.

from __future__ import annotations

from typing import Any, Dict, List

import requests

from ..._config import log
from ..context import CertReconContext
from ..models import CertRecord

NAME = "ct_logs"
PASSIVE = True
DEPENDS_ON: list = []
TOOLS: list = []

CRTSH_TIMEOUT = 45  # same lesson as domain_dns/subdomain_enum_passive.py: crt.sh's
# Postgres backend can be slow (30s+) on large/high-traffic domains
CERTSPOTTER_TIMEOUT = 15


def _from_crtsh(ctx: CertReconContext, domain: str) -> List[CertRecord]:
    records: List[CertRecord] = []
    try:
        ctx.record_query()
        resp = requests.get(
            "https://crt.sh/", params={"q": f"%.{domain}", "output": "json"},
            timeout=CRTSH_TIMEOUT,
        )
        if resp.status_code != 200:
            return []
        for entry in resp.json():
            names = [n.strip().lower() for n in (entry.get("name_value") or "").split("\n") if n.strip()]
            common_name = (entry.get("common_name") or "").strip().lower()
            sans = [n for n in names if n != common_name]
            is_wildcard = any(n.startswith("*.") for n in names) or common_name.startswith("*.")
            records.append(CertRecord(
                common_name=common_name or (names[0] if names else ""),
                sans=sans,
                issuer=(entry.get("issuer_name") or "").strip(),
                not_before=str(entry.get("not_before") or ""),
                not_after=str(entry.get("not_after") or ""),
                serial_number=str(entry.get("serial_number") or ""),
                source="crt.sh",
                is_wildcard=is_wildcard,
            ))
    except (requests.RequestException, ValueError) as e:
        log.debug(f"  crt.sh lookup failed: {e}")
    return records


def _from_certspotter(ctx: CertReconContext, domain: str) -> List[CertRecord]:
    records: List[CertRecord] = []
    try:
        ctx.record_query()
        resp = requests.get(
            "https://api.certspotter.com/v1/issuances",
            params={"domain": domain, "include_subdomains": "true", "expand": "dns_names"},
            timeout=CERTSPOTTER_TIMEOUT,
        )
        if resp.status_code != 200:
            return []
        for entry in resp.json():
            names = [n.strip().lower() for n in entry.get("dns_names", [])]
            if not names:
                continue
            is_wildcard = any(n.startswith("*.") for n in names)
            records.append(CertRecord(
                common_name=names[0],
                sans=names[1:],
                not_before=str(entry.get("not_before") or ""),
                not_after=str(entry.get("not_after") or ""),
                source="certspotter",
                is_wildcard=is_wildcard,
            ))
    except (requests.RequestException, ValueError) as e:
        log.debug(f"  certspotter lookup failed: {e}")
    return records


def run(ctx: CertReconContext) -> Dict[str, Any]:
    domain = ctx.target

    crtsh_records = _from_crtsh(ctx, domain)
    certspotter_records = _from_certspotter(ctx, domain)

    for record in crtsh_records + certspotter_records:
        ctx.add_ct_record(record)

    wildcard_records = [r for r in ctx.ct_records if r.is_wildcard]
    all_hostnames = sorted({
        name
        for r in ctx.ct_records
        for name in ([r.common_name] + r.sans)
        if name
    })

    return {
        "technique": NAME,
        "crtsh_count": len(crtsh_records),
        "certspotter_count": len(certspotter_records),
        "total_records": len(ctx.ct_records),
        "unique_hostnames": all_hostnames,
        "wildcard_certs": [r.to_dict() for r in wildcard_records],
        "wildcard_count": len(wildcard_records),
    }
