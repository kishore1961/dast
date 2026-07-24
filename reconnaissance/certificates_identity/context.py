## context.py
#
# CertReconContext: the shared state every certificates_identity technique reads from and
# writes to. Mirrors domain_dns/context.py's role (query-count telemetry, discovered
# state accumulators) but built around TLS sockets instead of DNS resolution.

from __future__ import annotations

import socket
import ssl
import threading
from typing import Any, Dict, List, Optional

from .._config import RECON_TLS_TIMEOUT, log
from .._helpers import ScopeGuard
from ..models import Finding
from ..tools.registry import ToolRegistry, get_registry
from .models import CertificateProfile, CertRecord

TLS_PORT = 443


class CertReconContext:
    """Per-target shared context. Not thread-safe for writes by default — techniques
    that run concurrently access shared collections via the provided helper methods,
    which are internally synchronized."""

    def __init__(
        self,
        target: str,
        registry: Optional[ToolRegistry] = None,
        only_passive: bool = False,
        timeout: float = RECON_TLS_TIMEOUT,
        extra_scope_allow: Optional[List[str]] = None,
    ) -> None:
        self.target = target.strip().rstrip(".").lower()
        self.only_passive = only_passive
        self.registry = registry or get_registry()
        self.timeout = timeout
        # Instantiated for consistency with the other domains, but — same conclusion
        # reached (and documented) during domain_dns's build — not actively enforced
        # on the live handshake below: ctx.target IS the recon target by construction,
        # so connecting to it is inherently in-scope, and there's no third-party host
        # involved the way a DNS resolver mediates domain_dns's queries.
        self.scope = ScopeGuard([self.target], extra_allow=extra_scope_allow)

        self._lock = threading.Lock()
        self.query_count = 0

        self.profile = CertificateProfile(domain=self.target)
        self.ct_records: List[CertRecord] = []  # populated by techniques/ct_logs.py

        self.results: Dict[str, Dict[str, Any]] = {}

    def record_query(self) -> None:
        """Thread-safe query-count increment for techniques doing their own network
        I/O outside fetch_live_cert() (e.g. ct_logs.py's CT-log API calls)."""
        with self._lock:
            self.query_count += 1

    # ── TLS helpers (query counting + graceful error handling centralized here) ───
    def default_ssl_context(self) -> ssl.SSLContext:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx

    def fetch_live_cert(self, port: int = TLS_PORT, ssl_context: Optional[ssl.SSLContext] = None) -> Optional[Dict[str, Any]]:
        """Connect via TLS and return {"der": bytes, "cipher": (name, proto, bits) or
        None, "version": str or None}, or None if the handshake fails entirely
        (connection refused/timeout/protocol not accepted — all folded into one
        "couldn't connect" outcome; callers that need to distinguish those, like
        tls_weakness.py's downgrade testing, should catch ssl.SSLError themselves
        instead of using this helper)."""
        with self._lock:
            self.query_count += 1
        context = ssl_context or self.default_ssl_context()
        try:
            with socket.create_connection((self.target, port), timeout=self.timeout) as sock:
                with context.wrap_socket(sock, server_hostname=self.target) as ssock:
                    der = ssock.getpeercert(binary_form=True)
                    return {"der": der, "cipher": ssock.cipher(), "version": ssock.version()}
        except Exception as e:
            log.debug(f"  TLS handshake failed on port {port}: {e}")
            return None

    # ── shared-state accumulators ──────────────────────────────────────────────────
    def add_ct_record(self, record: CertRecord) -> None:
        with self._lock:
            self.ct_records.append(record)
            self.profile.ct_records.append(record)

    def add_finding(self, finding: Finding) -> None:
        with self._lock:
            self.profile.findings.append(finding)

    def set_result(self, technique: str, data: Dict[str, Any]) -> None:
        with self._lock:
            self.results[technique] = data
