## wildcard_detect.py — technique #9: wildcard DNS detection
#
# Resolves a random, near-certainly-nonexistent subdomain; if it resolves anyway, the
# zone has a wildcard record and every brute-force hit needs to be compared against
# this baseline — same calibration pattern as web_application/content_bruteforce's
# soft-404 check. See reconnaissance/tools.md technique 9.

from __future__ import annotations

import uuid
from typing import Any, Dict

from ..context import DnsReconContext

NAME = "wildcard_detect"
PASSIVE = False
DEPENDS_ON: list = []
TOOLS: list = []


def run(ctx: DnsReconContext) -> Dict[str, Any]:
    probe_name = f"{uuid.uuid4().hex[:12]}-recon-wildcard-check.{ctx.target}"
    ips = ctx.resolve(probe_name, "A")
    cname = ctx.resolve(probe_name, "CNAME")

    wildcard_detected = bool(ips or cname)
    ctx.wildcard_baseline = sorted(ips)
    ctx.profile.wildcard_detected = wildcard_detected

    return {
        "technique": NAME,
        "probe_name": probe_name,
        "wildcard_detected": wildcard_detected,
        "baseline_ips": ctx.wildcard_baseline,
        "baseline_cname": cname[0] if cname else None,
    }
