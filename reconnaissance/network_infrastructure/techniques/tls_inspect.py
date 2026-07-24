## tls_inspect.py — technique #10: SSL/TLS inspection
#
# Ownership note (see both this domain's and certificates_identity/'s READMEs): the real
# TLS/cert inspection code lives in certificates_identity/ (cert_inspect.py,
# tls_weakness.py, mtls_detect.py). This technique does NOT reimplement chain parsing or
# weak-crypto checks — it calls certificates_identity.orchestrator.run_cert_recon()
# directly and folds the result into this domain's own profile/findings. Tagged
# PASSIVE=True for the same "one unavoidable baseline" reasoning cert_inspect.py itself
# uses: under --only-passive there's no open-TLS-port evidence to gate on (port_scan_tcp
# is skipped), so this still runs certificates_identity in --only-passive mode rather
# than skipping entirely — CT-log data plus one baseline handshake is worth having even
# in a fully passive run. See reconnaissance/tools.md technique 10.

from __future__ import annotations

from typing import Any, Dict

from .._patterns import TLS_LIKELY_PORTS
from ..context import NetworkReconContext

NAME = "tls_inspect"
PASSIVE = True
DEPENDS_ON = ["port_scan_tcp"]
TOOLS: list = []


def run(ctx: NetworkReconContext) -> Dict[str, Any]:
    open_tls_ports = [p.port for p in ctx.get_ports("tcp", "open") if p.port in TLS_LIKELY_PORTS]

    if not open_tls_ports and not ctx.only_passive:
        return {"technique": NAME, "skipped": "no open TLS-likely port found (active mode ran port_scan_tcp first)"}

    from ...certificates_identity.orchestrator import run_cert_recon

    cert_results = run_cert_recon([ctx.target], only_passive=ctx.only_passive)
    if not cert_results:
        return {"technique": NAME, "delegated_to": "certificates_identity", "error": "certificates_identity returned no result"}

    cert_result = cert_results[0]
    for _ in range(cert_result.query_count):
        ctx.record_probe()
    for finding in cert_result.profile.findings:
        ctx.add_finding(finding)

    tls_summary = {
        "live_cert": cert_result.profile.live_cert.to_dict() if cert_result.profile.live_cert else None,
        "live_cipher": cert_result.profile.live_cipher,
        "live_protocol": cert_result.profile.live_protocol,
        "weak_protocols_confirmed": cert_result.profile.weak_protocols_confirmed,
        "protocol_downgrade_testable": cert_result.profile.protocol_downgrade_testable,
        "mtls_required": cert_result.profile.mtls_required,
        "hostnames_found": cert_result.hostnames_found,
    }
    ctx.profile.tls_summary = tls_summary

    return {
        "technique": NAME,
        "delegated_to": "certificates_identity",
        "open_tls_ports": open_tls_ports,
        "cert_techniques_run": cert_result.techniques_run,
        "cert_techniques_failed": cert_result.techniques_failed,
        "tls_summary": tls_summary,
    }
