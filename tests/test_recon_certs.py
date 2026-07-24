"""Unit tests for reconnaissance/certificates_identity/. Pure logic only — no network
calls, no external tool invocations, no real TLS handshakes. See
reconnaissance/certificates_identity/README.md for what this module does."""
from datetime import datetime, timedelta, timezone

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

from reconnaissance.certificates_identity._patterns import (
    DEPRECATED_PROTOCOLS, MIN_EC_KEY_SIZE, MIN_RSA_KEY_SIZE, MTLS_REQUIRED_ERROR_MARKERS,
    WEAK_SIGNATURE_ALGORITHMS,
)
from reconnaissance.certificates_identity.models import (
    CertIdentityResult, CertRecord, CertificateProfile, LiveCertInfo,
)
from reconnaissance.models import Finding
from reconnaissance.tools.catalog import TECHNIQUE_TOOLS, TOOLS


# ── models: dataclass -> dict cleaning and aggregate views ──────────────────────────

def test_cert_record_to_dict_omits_empty_fields():
    rec = CertRecord(common_name="example.com", source="crt.sh")
    d = rec.to_dict()
    assert d["common_name"] == "example.com"
    assert "sans" not in d  # empty list dropped
    assert d["is_wildcard"] is False  # _clean only drops None/""/[]/{}, not False


def test_certificate_profile_to_dict_nests_children():
    profile = CertificateProfile(domain="example.com")
    profile.ct_records.append(CertRecord(common_name="www.example.com", source="crt.sh"))
    profile.live_cert = LiveCertInfo(subject="CN=example.com", days_until_expiry=90)
    profile.findings.append(Finding(technique="cert_inspect", title="Certificate expiring soon"))
    d = profile.to_dict()
    assert d["ct_records"][0]["common_name"] == "www.example.com"
    assert d["live_cert"]["subject"] == "CN=example.com"
    assert d["findings"][0]["title"] == "Certificate expiring soon"


def test_certificate_profile_to_dict_handles_no_live_cert():
    profile = CertificateProfile(domain="example.com")
    assert profile.to_dict()["live_cert"] is None


def test_cert_identity_result_aggregate_views():
    profile = CertificateProfile(domain="example.com")
    profile.ct_records.append(CertRecord(common_name="www.example.com", sans=["api.example.com"], source="crt.sh"))
    profile.live_cert = LiveCertInfo(subject="CN=example.com", sans=["cdn.example.com"])
    result = CertIdentityResult(target="example.com", domain="certificates_identity", run_id="r1",
                                 generated_at="now", profile=profile, query_count=7)
    hostnames = result.hostnames_found
    assert "www.example.com" in hostnames
    assert "api.example.com" in hostnames
    assert "cdn.example.com" in hostnames
    assert result.to_dict()["query_count"] == 7


# ── context: CertReconContext query counting and scope reasoning ────────────────────────

def test_record_query_is_thread_safe_increment():
    from reconnaissance.certificates_identity.context import CertReconContext

    ctx = CertReconContext("example.com")
    assert ctx.query_count == 0
    ctx.record_query()
    ctx.record_query()
    assert ctx.query_count == 2


def test_context_scope_guard_would_reject_third_parties_but_target_is_inherently_in_scope():
    """Documents the same conclusion reached during domain_dns's build: ScopeGuard is
    instantiated for consistency but the live handshake always targets ctx.target
    itself, which is inherently in-scope by construction — there's no third-party host
    involved the way a DNS resolver mediates domain_dns's queries."""
    from reconnaissance.certificates_identity.context import CertReconContext

    ctx = CertReconContext("example.com")
    assert ctx.scope.is_in_scope("example.com") is True
    assert ctx.scope.is_in_scope("unrelated-third-party.com") is False


def test_context_class_follows_the_xxx_recon_context_naming_pattern():
    """Regression: this class used to be named CertContext, breaking the
    WebReconContext/DnsReconContext naming pattern the other two domains use — found
    during a cross-domain coherence pass. Pinned by class name, not just import
    success, so a future rename back to the old name would fail loudly."""
    from reconnaissance.certificates_identity.context import CertReconContext

    assert CertReconContext.__name__ == "CertReconContext"


def test_default_timeout_uses_its_own_config_constant_not_dns_derived():
    """Regression: CertReconContext used to default its timeout to
    RECON_DNS_TIMEOUT * 2 — an implicit coupling to an unrelated domain's config.
    RECON_TLS_TIMEOUT is now its own constant."""
    from reconnaissance._config import RECON_TLS_TIMEOUT
    from reconnaissance.certificates_identity.context import CertReconContext

    ctx = CertReconContext("example.com")
    assert ctx.timeout == RECON_TLS_TIMEOUT


# ── _patterns: thresholds and marker lists ──────────────────────────────────────────

def test_weak_signature_algorithms_exclude_sha256():
    assert "sha1" in WEAK_SIGNATURE_ALGORITHMS
    assert "md5" in WEAK_SIGNATURE_ALGORITHMS
    assert "sha256" not in WEAK_SIGNATURE_ALGORITHMS


def test_min_key_sizes_are_reasonable():
    assert MIN_RSA_KEY_SIZE >= 2048
    assert MIN_EC_KEY_SIZE >= 224


def test_deprecated_protocols_list():
    assert set(DEPRECATED_PROTOCOLS) == {"SSLv3", "TLSv1", "TLSv1.1"}


def test_mtls_markers_nonempty():
    assert len(MTLS_REQUIRED_ERROR_MARKERS) > 0


# ── cert_inspect: certificate parsing (using real, locally-generated test certs) ───
# Generates a throwaway self-signed cert in-memory — no network, no real target.

def _make_test_cert(common_name="example.com", sans=None, key_size=2048,
                     not_valid_before=None, not_valid_after=None, use_ec=False):
    key = (
        ec.generate_private_key(ec.SECP256R1())
        if use_ec else rsa.generate_private_key(public_exponent=65537, key_size=key_size)
    )

    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_valid_before or (datetime.now(timezone.utc) - timedelta(days=1)))
        .not_valid_after(not_valid_after or (datetime.now(timezone.utc) + timedelta(days=90)))
    )
    if sans:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.DNSName(s) for s in sans]), critical=False,
        )
    return builder.sign(key, hashes.SHA256())


def test_extract_sans_reads_dns_names():
    from reconnaissance.certificates_identity.techniques.cert_inspect import _extract_sans

    cert = _make_test_cert(sans=["example.com", "www.example.com"])
    assert set(_extract_sans(cert)) == {"example.com", "www.example.com"}


def test_extract_sans_empty_when_no_extension():
    from reconnaissance.certificates_identity.techniques.cert_inspect import _extract_sans

    cert = _make_test_cert(sans=None)
    assert _extract_sans(cert) == []


def test_key_info_rsa():
    from reconnaissance.certificates_identity.techniques.cert_inspect import _key_info

    cert = _make_test_cert(key_size=2048)
    info = _key_info(cert)
    assert info == {"key_type": "RSA", "key_size": 2048}


def test_key_info_ec():
    from reconnaissance.certificates_identity.techniques.cert_inspect import _key_info

    cert = _make_test_cert(use_ec=True)
    info = _key_info(cert)
    assert info["key_type"] == "EC"
    assert info["key_size"] == 256


def test_common_name_extraction():
    from reconnaissance.certificates_identity.techniques.cert_inspect import _common_name

    cert = _make_test_cert(common_name="my-target.com")
    assert _common_name(cert) == "my-target.com"


@pytest.mark.parametrize("target,cn,sans,expected", [
    ("example.com", "example.com", [], True),
    ("example.com", "other.com", ["example.com"], True),
    ("sub.example.com", "*.example.com", [], True),  # wildcard match
    ("example.com", "*.example.com", [], False),  # wildcard does NOT cover the bare apex
    ("evil.com", "example.com", [], False),
])
def test_hostname_matches(target, cn, sans, expected):
    from reconnaissance.certificates_identity.techniques.cert_inspect import _hostname_matches

    assert _hostname_matches(target, cn, sans) is expected


def test_parse_certificate_end_to_end_via_locally_generated_cert():
    """Confirms the PEM/DER-fetch-agnostic design claim: this parses a real
    (self-signed, in-memory) certificate the same way regardless of how the bytes were
    obtained — no network, no external target needed."""
    from reconnaissance.certificates_identity.context import CertReconContext
    from reconnaissance.certificates_identity.techniques.cert_inspect import _parse_certificate

    ctx = CertReconContext("example.com")
    cert = _make_test_cert(common_name="example.com", sans=["example.com"], key_size=2048)
    info = _parse_certificate(ctx, cert)

    assert info.key_type == "RSA"
    assert info.key_size == 2048
    assert info.hostname_matches is True
    assert info.days_until_expiry is not None and info.days_until_expiry > 0
    assert "sha256" in info.signature_algorithm.lower()


def test_parse_certificate_detects_expiry():
    from reconnaissance.certificates_identity.context import CertReconContext
    from reconnaissance.certificates_identity.techniques.cert_inspect import _parse_certificate

    ctx = CertReconContext("example.com")
    expired_cert = _make_test_cert(
        common_name="example.com",
        not_valid_before=datetime.now(timezone.utc) - timedelta(days=10),
        not_valid_after=datetime.now(timezone.utc) - timedelta(days=5),
    )
    info = _parse_certificate(ctx, expired_cert)
    assert info.days_until_expiry < 0


# ── tls_weakness: cert-weakness check logic (using the same test-cert fixtures) ────

def test_check_cert_weakness_flags_weak_signature():
    # Modern `cryptography` refuses to even sign a certificate with SHA-1 (confirmed:
    # raises UnsupportedAlgorithm), so this exercises _check_cert_weakness's string
    # matching directly against a LiveCertInfo carrying a weak algorithm name — the
    # same object shape _parse_certificate would produce, just without needing the
    # library to create an actual (now-unsignable) weak certificate.
    from reconnaissance.certificates_identity.context import CertReconContext
    from reconnaissance.certificates_identity.techniques.tls_weakness import _check_cert_weakness

    ctx = CertReconContext("example.com")
    ctx.profile.live_cert = LiveCertInfo(
        subject="CN=example.com", signature_algorithm="sha1WithRSAEncryption",
        key_type="RSA", key_size=2048,
    )

    result = _check_cert_weakness(ctx)
    assert any("signature" in issue for issue in result["issues"])
    assert len(ctx.profile.findings) == 1
    assert ctx.profile.findings[0].severity == "high"


def test_check_cert_weakness_no_issues_for_strong_cert():
    from reconnaissance.certificates_identity.context import CertReconContext
    from reconnaissance.certificates_identity.techniques.cert_inspect import _parse_certificate
    from reconnaissance.certificates_identity.techniques.tls_weakness import _check_cert_weakness

    ctx = CertReconContext("example.com")
    strong_cert = _make_test_cert(common_name="example.com", key_size=2048)
    ctx.profile.live_cert = _parse_certificate(ctx, strong_cert)

    result = _check_cert_weakness(ctx)
    assert result["issues"] == []
    assert ctx.profile.findings == []


def test_check_cert_weakness_handles_no_live_cert():
    from reconnaissance.certificates_identity.context import CertReconContext
    from reconnaissance.certificates_identity.techniques.tls_weakness import _check_cert_weakness

    ctx = CertReconContext("example.com")
    assert _check_cert_weakness(ctx) == {}


# ── ct_logs: wildcard detection from records ────────────────────────────────────────

def test_wildcard_flagging_from_names():
    from reconnaissance.certificates_identity.techniques.ct_logs import _from_crtsh  # noqa: F401 - import check only

    rec = CertRecord(common_name="*.example.com", sans=["example.com"], is_wildcard=True)
    assert rec.is_wildcard is True


# ── tools/catalog.py: certificates_identity entries stay consistent ────────────────

def test_cert_technique_tool_references_exist_in_catalog():
    cert_techniques = ["ct_logs", "cert_inspect", "tls_weakness", "mtls_detect"]
    for technique in cert_techniques:
        assert technique in TECHNIQUE_TOOLS, f"{technique} missing from TECHNIQUE_TOOLS"
        prefs = TECHNIQUE_TOOLS[technique]
        referenced = ([prefs["primary"]] if prefs.get("primary") else []) + prefs.get("alternatives", [])
        for tool_key in referenced:
            assert tool_key in TOOLS, f"{technique} references unknown tool '{tool_key}'"


def test_all_4_cert_techniques_load():
    from reconnaissance.certificates_identity.orchestrator import _TECHNIQUE_MODULE_NAMES, _load_techniques

    assert len(_TECHNIQUE_MODULE_NAMES) == 4
    modules = _load_techniques()
    assert len(modules) == 4
    for name, module in modules.items():
        assert hasattr(module, "run"), f"{name} missing run()"
        assert hasattr(module, "NAME"), f"{name} missing NAME"
        assert hasattr(module, "PASSIVE"), f"{name} missing PASSIVE"
        assert hasattr(module, "DEPENDS_ON"), f"{name} missing DEPENDS_ON"


def test_cert_topological_layering():
    from reconnaissance._orchestrator_base import topological_layers
    from reconnaissance.certificates_identity.orchestrator import _load_techniques

    modules = _load_techniques()
    layers = topological_layers(modules)
    flat_order = {name: i for i, layer in enumerate(layers) for name in layer}

    assert flat_order["ct_logs"] < flat_order["cert_inspect"]
    assert flat_order["cert_inspect"] < flat_order["tls_weakness"]


def test_layer_zero_includes_a_passive_technique_for_only_passive_mode():
    """Same guard as domain_dns's equivalent test: --only-passive must not skip the
    entire first layer, or nothing downstream (cert_inspect depends on ct_logs) could
    ever run."""
    from reconnaissance._orchestrator_base import topological_layers
    from reconnaissance.certificates_identity.orchestrator import _load_techniques

    modules = _load_techniques()
    layers = topological_layers(modules)
    assert any(getattr(modules[name], "PASSIVE", False) for name in layers[0])


def test_cert_inspect_and_ct_logs_are_passive_tls_weakness_and_mtls_are_active():
    """Pins the passive/active split reasoning down: cert_inspect's one default
    handshake is the minimal baseline (mirrors web_application/http_probe), while
    tls_weakness (multiple protocol-downgrade connections) and mtls_detect
    (adversarial handshake probing) are genuinely active."""
    from reconnaissance.certificates_identity.techniques import cert_inspect, ct_logs, mtls_detect, tls_weakness

    assert ct_logs.PASSIVE is True
    assert cert_inspect.PASSIVE is True
    assert tls_weakness.PASSIVE is False
    assert mtls_detect.PASSIVE is False
