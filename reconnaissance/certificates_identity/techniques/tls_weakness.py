## tls_weakness.py — technique #3: weak-crypto detection
#
# Reuses cert_inspect's already-parsed certificate for signature-algorithm/key-size
# checks (no new connection needed for those); only the protocol-downgrade attempts
# open new connections. OpenSSL 3.x disables legacy protocols/ciphers by default at
# its "security level" — whether a given protocol can even be *attempted* depends on
# the local build, so this reports protocol_downgrade_testable per protocol rather
# than silently reporting "secure" when it simply couldn't test. See
# reconnaissance/tools.md technique 3.

from __future__ import annotations

import ssl
from typing import Any, Dict

from ...models import Finding
from .._patterns import DEPRECATED_PROTOCOLS, MIN_EC_KEY_SIZE, MIN_RSA_KEY_SIZE, WEAK_SIGNATURE_ALGORITHMS
from ..context import CertReconContext

NAME = "tls_weakness"
PASSIVE = False
DEPENDS_ON = ["cert_inspect"]
TOOLS = ["openssl"]

_PROTOCOL_MAP = {
    "SSLv3": getattr(ssl.TLSVersion, "SSLv3", None),
    "TLSv1": getattr(ssl.TLSVersion, "TLSv1", None),
    "TLSv1.1": getattr(ssl.TLSVersion, "TLSv1_1", None),
}


def _check_cert_weakness(ctx: CertReconContext) -> Dict[str, Any]:
    live_cert = ctx.profile.live_cert
    if not live_cert:
        return {}

    issues = []
    sig_algo = (live_cert.signature_algorithm or "").lower()
    for weak in WEAK_SIGNATURE_ALGORITHMS:
        if weak in sig_algo:
            issues.append(f"weak signature algorithm ({live_cert.signature_algorithm})")
            ctx.add_finding(Finding(
                technique=NAME, title=f"Weak certificate signature algorithm: {live_cert.signature_algorithm}",
                severity="high", url=ctx.target, evidence=sig_algo,
            ))
            break

    if live_cert.key_size:
        min_size = MIN_RSA_KEY_SIZE if live_cert.key_type == "RSA" else MIN_EC_KEY_SIZE
        if live_cert.key_size < min_size:
            issues.append(f"weak key size ({live_cert.key_type} {live_cert.key_size} bits)")
            ctx.add_finding(Finding(
                technique=NAME, title=f"Weak certificate key size: {live_cert.key_type} {live_cert.key_size} bits",
                severity="medium", url=ctx.target,
                evidence=f"minimum recommended: {min_size} bits",
            ))

    return {"issues": issues}


def _try_protocol(ctx: CertReconContext, protocol_name: str) -> Dict[str, Any]:
    """Returns {"testable": bool, "accepted": bool}. testable=False means the local
    OpenSSL build refused to even attempt this protocol (not the same as the server
    rejecting it)."""
    version = _PROTOCOL_MAP.get(protocol_name)
    if version is None:
        return {"testable": False, "accepted": False}

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    try:
        context.minimum_version = version
        context.maximum_version = version
        try:
            context.set_ciphers("DEFAULT@SECLEVEL=0")
        except ssl.SSLError:
            pass
    except (ValueError, ssl.SSLError):
        return {"testable": False, "accepted": False}

    result = ctx.fetch_live_cert(ssl_context=context)
    if result is not None:
        return {"testable": True, "accepted": True}
    return {"testable": True, "accepted": False}


def run(ctx: CertReconContext) -> Dict[str, Any]:
    cert_weakness = _check_cert_weakness(ctx)

    protocol_results: Dict[str, Dict[str, Any]] = {}
    weak_confirmed = []
    for protocol_name in DEPRECATED_PROTOCOLS:
        outcome = _try_protocol(ctx, protocol_name)
        protocol_results[protocol_name] = outcome
        if outcome["testable"] and outcome["accepted"]:
            weak_confirmed.append(protocol_name)
            ctx.add_finding(Finding(
                technique=NAME, title=f"Deprecated TLS protocol accepted: {protocol_name}",
                severity="high", url=ctx.target,
                evidence=f"Server completed a handshake using {protocol_name}",
            ))

    ctx.profile.weak_protocols_confirmed = weak_confirmed
    ctx.profile.protocol_downgrade_testable = {
        name: r["testable"] for name, r in protocol_results.items()
    }

    if ctx.profile.live_protocol and "TLSv1.3" not in ctx.profile.live_protocol:
        ctx.add_finding(Finding(
            technique=NAME, title="No TLS 1.3 negotiated on default connection",
            severity="info", url=ctx.target,
            evidence=f"Negotiated {ctx.profile.live_protocol}",
        ))

    return {
        "technique": NAME,
        "cert_weakness": cert_weakness,
        "protocol_downgrade_results": protocol_results,
        "weak_protocols_confirmed": weak_confirmed,
        "live_protocol": ctx.profile.live_protocol,
        "live_cipher": ctx.profile.live_cipher,
    }
