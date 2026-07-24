## mtls_detect.py — technique #4: client-cert / mTLS detection
#
# Best-effort: attempts a normal handshake with no client certificate offered. A
# server that *mandates* mTLS typically fails the handshake with a certificate-related
# alert; a server that merely *requests* one (optional) still succeeds. This technique
# cannot always distinguish "required" from "requested but optional" — see
# reconnaissance/tools.md technique 4 — and reports mtls_required=None (inconclusive)
# rather than guessing when the failure doesn't match a known marker.

from __future__ import annotations

import socket
import ssl
from typing import Any, Dict

from ...models import Finding
from .._patterns import MTLS_REQUIRED_ERROR_MARKERS
from ..context import CertReconContext, TLS_PORT

NAME = "mtls_detect"
PASSIVE = False
DEPENDS_ON: list = []
TOOLS: list = []


def run(ctx: CertReconContext) -> Dict[str, Any]:
    context = ctx.default_ssl_context()
    ctx.record_query()

    error_message = None
    handshake_succeeded = False
    try:
        with socket.create_connection((ctx.target, TLS_PORT), timeout=ctx.timeout) as sock:
            with context.wrap_socket(sock, server_hostname=ctx.target):
                handshake_succeeded = True
    except ssl.SSLError as e:
        error_message = str(e)
    except Exception as e:
        error_message = str(e)

    mtls_required: Any = None  # inconclusive by default
    if handshake_succeeded:
        mtls_required = False
    elif error_message:
        lowered = error_message.lower()
        if any(marker in lowered for marker in MTLS_REQUIRED_ERROR_MARKERS):
            mtls_required = True

    ctx.profile.mtls_required = mtls_required

    if mtls_required is True:
        ctx.add_finding(Finding(
            technique=NAME, title="Client certificate (mTLS) appears to be required",
            severity="info", url=ctx.target,
            evidence=f"Handshake without a client cert failed: {error_message}",
        ))

    return {
        "technique": NAME,
        "handshake_succeeded": handshake_succeeded,
        "mtls_required": mtls_required,
        "error_message": error_message,
    }
