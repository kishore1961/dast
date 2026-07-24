## _patterns.py
#
# certificates_identity-specific thresholds and signature lists: weak signature
# algorithms, minimum acceptable RSA key size, and the deprecated-protocol list
# tls_weakness.py attempts to downgrade to.

# ── Weak certificate signature algorithms (technique #3) ──────────────────────────
# cryptography's signature_algorithm_oid._name gives strings like
# "sha256WithRSAEncryption" — match on the hash-algorithm substring.
WEAK_SIGNATURE_ALGORITHMS = ["md5", "sha1"]

# ── Minimum key sizes considered acceptable (technique #3) ────────────────────────
MIN_RSA_KEY_SIZE = 2048
MIN_EC_KEY_SIZE = 224  # NIST P-224 equivalent; most modern EC certs use P-256 (256) or higher

# ── Deprecated TLS protocols to attempt downgrading to (technique #3) ─────────────
# Ordered oldest-first. Whether a given one can even be *attempted* depends on the
# local OpenSSL build's security level (OpenSSL 3.x disables these by default) — see
# tls_weakness.py's protocol_downgrade_testable reporting.
DEPRECATED_PROTOCOLS = ["SSLv3", "TLSv1", "TLSv1.1"]

# ── mTLS handshake-failure indicators (technique #4) ───────────────────────────────
# Substrings seen in ssl.SSLError messages when a server requires (not just offers) a
# client certificate and none was provided. Best-effort, not exhaustive — see
# mtls_detect.py's caveat about not always being able to distinguish "required" from
# "requested but optional."
MTLS_REQUIRED_ERROR_MARKERS = [
    "certificate required", "certificate_required", "bad certificate",
    "handshake failure", "no certificate", "peer did not return a certificate",
]
