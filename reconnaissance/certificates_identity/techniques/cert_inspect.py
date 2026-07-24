## cert_inspect.py — technique #2: SAN/CN + chain/issuer inspection
#
# The one live TLS handshake — tagged passive for the same reason
# web_application/http_probe's single GET is: it's the unavoidable minimal baseline
# (no more intrusive than any browser loading the page), and everything useful here
# (subject, issuer, SANs, validity, serial) comes from that one connection. Whether the
# raw cert bytes come from `openssl s_client`'s PEM output or Python's own socket
# connection, both converge on cryptography.x509 for parsing — one parser, two ways of
# obtaining the cert. See reconnaissance/tools.md technique 2.

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any, Dict, Optional

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from ...models import Finding
from ..context import CertReconContext, TLS_PORT
from ..models import LiveCertInfo

NAME = "cert_inspect"
PASSIVE = True
DEPENDS_ON = ["ct_logs"]
TOOLS = ["openssl"]

_PEM_RE = re.compile(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", re.DOTALL)
EXPIRY_WARNING_DAYS = 30


def _via_openssl(ctx: CertReconContext) -> Optional[x509.Certificate]:
    tr = ctx.registry.run(
        "openssl", ["s_client", "-connect", f"{ctx.target}:{TLS_PORT}", "-servername", ctx.target],
        timeout=15, input_text="",
    )
    ctx.record_query()
    if not tr.stdout:
        return None
    match = _PEM_RE.search(tr.stdout)
    if not match:
        return None
    try:
        return x509.load_pem_x509_certificate(match.group(0).encode("utf-8"))
    except Exception:
        return None


def _via_socket(ctx: CertReconContext) -> Optional[Dict[str, Any]]:
    result = ctx.fetch_live_cert()
    if not result or not result.get("der"):
        return None
    try:
        cert = x509.load_der_x509_certificate(result["der"])
        return {"cert": cert, "cipher": result.get("cipher"), "version": result.get("version")}
    except Exception:
        return None


def _extract_sans(cert: x509.Certificate) -> list:
    try:
        ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        return ext.value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        return []


def _key_info(cert: x509.Certificate) -> Dict[str, Any]:
    pub_key = cert.public_key()
    if isinstance(pub_key, rsa.RSAPublicKey):
        return {"key_type": "RSA", "key_size": pub_key.key_size}
    if isinstance(pub_key, ec.EllipticCurvePublicKey):
        return {"key_type": "EC", "key_size": pub_key.key_size}
    return {"key_type": type(pub_key).__name__, "key_size": None}


def _common_name(cert: x509.Certificate) -> str:
    attrs = cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
    return attrs[0].value if attrs else ""


def _hostname_matches(target: str, cn: str, sans: list) -> bool:
    candidates = [cn.lower()] + [s.lower() for s in sans]
    for candidate in candidates:
        if candidate == target:
            return True
        if candidate.startswith("*.") and target.endswith(candidate[1:]):
            return True
    return False


def _parse_certificate(ctx: CertReconContext, cert: x509.Certificate) -> LiveCertInfo:
    sans = _extract_sans(cert)
    cn = _common_name(cert)
    key_info = _key_info(cert)
    not_after = cert.not_valid_after_utc
    days_left = (not_after - datetime.now(timezone.utc)).days

    return LiveCertInfo(
        subject=cert.subject.rfc4514_string(),
        issuer=cert.issuer.rfc4514_string(),
        sans=sans,
        not_before=cert.not_valid_before_utc.isoformat(),
        not_after=not_after.isoformat(),
        serial_number=str(cert.serial_number),
        signature_algorithm=cert.signature_algorithm_oid._name,
        key_type=key_info["key_type"],
        key_size=key_info["key_size"],
        days_until_expiry=days_left,
        hostname_matches=_hostname_matches(ctx.target, cn, sans),
    )


def run(ctx: CertReconContext) -> Dict[str, Any]:
    result: Dict[str, Any] = {"technique": NAME}

    tool = ctx.registry.choose(NAME)
    cert = None
    cipher = version = None

    if tool == "openssl":
        cert = _via_openssl(ctx)

    if cert is None:
        via_socket = _via_socket(ctx)
        if via_socket:
            cert = via_socket["cert"]
            cipher = via_socket["cipher"]
            version = via_socket["version"]
        tool = None if cert is None else (tool or "python-ssl")

    if cert is None:
        result["error"] = "TLS handshake failed or no certificate presented"
        return result

    live_info = _parse_certificate(ctx, cert)
    ctx.profile.live_cert = live_info
    if cipher:
        ctx.profile.live_cipher = cipher[0]
    if version:
        ctx.profile.live_protocol = version

    if live_info.days_until_expiry is not None:
        if live_info.days_until_expiry < 0:
            ctx.add_finding(Finding(
                technique=NAME, title="Certificate has expired", severity="high",
                url=ctx.target, evidence=f"Expired {-live_info.days_until_expiry} days ago",
            ))
        elif live_info.days_until_expiry < EXPIRY_WARNING_DAYS:
            ctx.add_finding(Finding(
                technique=NAME, title="Certificate expiring soon", severity="medium",
                url=ctx.target, evidence=f"{live_info.days_until_expiry} days until expiry",
            ))

    if not live_info.hostname_matches:
        ctx.add_finding(Finding(
            technique=NAME, title="Certificate hostname mismatch",
            severity="medium", url=ctx.target,
            evidence=f"Served cert covers {live_info.sans or [live_info.subject]}, not {ctx.target}",
        ))

    result.update({
        "tool_used": tool,
        "live_cert": live_info.to_dict(),
        "cipher": ctx.profile.live_cipher,
        "protocol": ctx.profile.live_protocol,
    })
    return result
