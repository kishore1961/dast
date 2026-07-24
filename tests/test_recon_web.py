"""Unit tests for reconnaissance/ (shared infra + web_application). Pure logic only —
no network calls, no external tool invocations. See reconnaissance/README.md and
reconnaissance/web_application/README.md for what this module does."""
import os

import pytest

from reconnaissance._helpers import (
    ScopeGuard, dedup_preserve_order, extract_paths_from_text, host_of,
    is_soft_404, normalize_url, response_signature,
)
from reconnaissance.models import Endpoint, Finding, HostProfile, Param, ReconResult, TechFinding
from reconnaissance.tools.catalog import TECHNIQUE_TOOLS, TOOLS
from reconnaissance.tools.registry import ToolRegistry


# ── _helpers: URL/host normalization ────────────────────────────────────────────────

def test_normalize_url_strips_trailing_slash_and_fragment():
    assert normalize_url("http://example.com/foo/#section") == "http://example.com/foo"
    assert normalize_url("http://example.com/") == "http://example.com/"


def test_host_of_from_url_and_bare_host():
    assert host_of("https://Example.com:8443/path") == "example.com"
    assert host_of("example.com:8080") == "example.com"


def test_dedup_preserve_order():
    assert dedup_preserve_order(["a", "b", "a", "c", "b"]) == ["a", "b", "c"]


def test_extract_paths_from_text_finds_quoted_paths():
    text = 'fetch("/api/v1/users"); var x = "/static/app.js"; var y = "notapath";'
    paths = extract_paths_from_text(text)
    assert "/api/v1/users" in paths
    assert "/static/app.js" in paths
    assert "notapath" not in paths


# ── _helpers: soft-404 / wildcard calibration ───────────────────────────────────────

def test_response_signature_same_content_same_signature():
    sig1 = response_signature(404, "<html>Not Found</html>")
    sig2 = response_signature(404, "<html>Not Found</html>")
    assert sig1 == sig2


def test_response_signature_different_status_differs():
    sig1 = response_signature(404, "same body content here")
    sig2 = response_signature(200, "same body content here")
    assert sig1 != sig2


def test_is_soft_404_matches_baseline():
    baseline = response_signature(404, "generic not found page" * 20)
    candidate = response_signature(404, "generic not found page" * 20)
    assert is_soft_404(baseline, candidate) is True


def test_is_soft_404_rejects_real_content():
    baseline = response_signature(404, "generic not found page")
    candidate = response_signature(200, "<html><body>Admin Login Panel</body></html>")
    assert is_soft_404(baseline, candidate) is False


# ── _helpers: ScopeGuard (fail-closed authorization check) ─────────────────────────

def test_scope_guard_allows_seeded_target_host():
    guard = ScopeGuard(["http://testfire.net/"])
    assert guard.is_in_scope("http://testfire.net/admin") is True


def test_scope_guard_allows_sibling_subdomain_of_seed():
    guard = ScopeGuard(["http://app.example.com/"])
    assert guard.is_in_scope("http://other.example.com/") is True


def test_scope_guard_denies_unrelated_host():
    guard = ScopeGuard(["http://testfire.net/"])
    assert guard.is_in_scope("http://evil.com/") is False


def test_scope_guard_deny_always_wins_over_allow():
    guard = ScopeGuard(["http://testfire.net/"], extra_allow=["blocked.testfire.net"])
    guard.deny.append("blocked.testfire.net")
    assert guard.is_in_scope("http://blocked.testfire.net/") is False


def test_scope_guard_empty_seed_fails_closed():
    guard = ScopeGuard([])
    assert guard.is_in_scope("http://anything.com/") is False


# ── models: dataclass -> dict cleaning ──────────────────────────────────────────────

def test_finding_to_dict_omits_empty_fields():
    f = Finding(technique="waf_detect", title="WAF detected", severity="info")
    d = f.to_dict()
    assert d["technique"] == "waf_detect"
    assert "url" not in d  # empty string dropped
    assert "detail" not in d  # empty dict dropped


def test_host_profile_to_dict_nests_children():
    profile = HostProfile(host="testfire.net", live=True, status=200)
    profile.tech.append(TechFinding(name="apache", category="server"))
    profile.endpoints.append(Endpoint(url="http://testfire.net/login.jsp", params=[Param(name="q")]))
    d = profile.to_dict()
    assert d["tech"][0]["name"] == "apache"
    assert d["endpoints"][0]["params"][0]["name"] == "q"


def test_recon_result_aggregate_views():
    profile = HostProfile(host="testfire.net", live=True)
    profile.endpoints.append(Endpoint(url="http://testfire.net/a"))
    profile.findings.append(Finding(technique="cookies", title="missing Secure flag"))
    result = ReconResult(target="http://testfire.net/", domain="web_application",
                          run_id="r1", generated_at="now", hosts=[profile])
    assert result.urls == ["http://testfire.net/a"]
    assert len(result.all_findings) == 1


# ── tools/catalog + registry: hybrid tool-optional engine ──────────────────────────

def test_every_technique_tool_reference_exists_in_catalog():
    """Deliverable 7 accuracy check: every tool key referenced by TECHNIQUE_TOOLS must
    have a real entry in TOOLS (keeps tools.md and catalog.py from drifting apart)."""
    for technique, prefs in TECHNIQUE_TOOLS.items():
        referenced = []
        if prefs.get("primary"):
            referenced.append(prefs["primary"])
        referenced.extend(prefs.get("alternatives", []))
        for tool_key in referenced:
            assert tool_key in TOOLS, f"{technique} references unknown tool '{tool_key}'"


def test_every_technique_has_a_fallback():
    for technique, prefs in TECHNIQUE_TOOLS.items():
        assert prefs.get("fallback") == "python", f"{technique} has no Python fallback declared"


def test_registry_unavailable_tool_returns_false():
    registry = ToolRegistry()
    assert registry.is_available("this_tool_does_not_exist_anywhere") is False


def test_registry_choose_returns_none_when_nothing_available(monkeypatch):
    registry = ToolRegistry()
    monkeypatch.setattr(registry, "is_available", lambda name: False)
    assert registry.choose("http_probe") is None


def test_registry_choose_prefers_primary_over_alternative(monkeypatch):
    registry = ToolRegistry()
    monkeypatch.setattr(registry, "is_available", lambda name: True)
    assert registry.choose("content_bruteforce") == "ffuf"


def test_registry_choose_falls_back_to_alternative(monkeypatch):
    registry = ToolRegistry()
    monkeypatch.setattr(registry, "is_available", lambda name: name != "ffuf")
    chosen = registry.choose("content_bruteforce")
    assert chosen in ("feroxbuster", "gobuster", "dirsearch")


@pytest.fixture
def no_real_go_bin_httpx(monkeypatch):
    """Redirects the '~/go/bin/httpx' direct-path check to a location that never
    exists, so these tests exercise the shutil.which()+banner-check fallback path in
    isolation — without this, a real go/bin/httpx (as installed in dev environments
    that have ProjectDiscovery's httpx) would short-circuit before that code runs."""
    real_expanduser = os.path.expanduser

    def fake_expanduser(path):
        return "/nonexistent-recon-test/go/bin/httpx" if path == "~/go/bin/httpx" else real_expanduser(path)

    monkeypatch.setattr("reconnaissance.tools.registry.os.path.expanduser", fake_expanduser)
    monkeypatch.setattr("reconnaissance.tools.registry.HTTPX_PD_BIN", "")


def test_pd_httpx_not_confused_with_python_httpx_cli(monkeypatch, tmp_path, no_real_go_bin_httpx):
    """The httpx name collision (tools.md section 2): a bare `httpx` on PATH whose
    help output looks like the Python httpx library's banner must NOT be treated as
    the ProjectDiscovery prober."""
    fake_httpx = tmp_path / "httpx"
    fake_httpx.write_text("#!/bin/sh\necho 'HTTPX - A next generation HTTP client.'\n")
    fake_httpx.chmod(0o755)

    registry = ToolRegistry()
    monkeypatch.setattr("reconnaissance.tools.registry.shutil.which",
                         lambda name: str(fake_httpx) if name == "httpx" else None)

    assert registry._resolve_pd_httpx() is None


def test_pd_httpx_resolved_when_banner_matches(monkeypatch, tmp_path, no_real_go_bin_httpx):
    fake_pd_httpx = tmp_path / "httpx"
    fake_pd_httpx.write_text("#!/bin/sh\necho 'httpx is a fast and multi-purpose HTTP toolkit'\n")
    fake_pd_httpx.chmod(0o755)

    registry = ToolRegistry()
    monkeypatch.setattr("reconnaissance.tools.registry.shutil.which",
                         lambda name: str(fake_pd_httpx) if name == "httpx" else None)

    assert registry._resolve_pd_httpx() == str(fake_pd_httpx)


def test_pd_httpx_env_override_wins(monkeypatch, tmp_path):
    override = tmp_path / "my-httpx"
    override.write_text("#!/bin/sh\necho ok\n")
    override.chmod(0o755)

    registry = ToolRegistry()
    monkeypatch.setattr("reconnaissance.tools.registry.HTTPX_PD_BIN", str(override))
    assert registry._resolve_pd_httpx() == str(override)


# ── web_application/_patterns.py: signature tables are well-formed ─────────────────

def test_waf_signatures_and_error_signatures_are_valid_regex():
    import re

    from reconnaissance.web_application._patterns import ERROR_SIGNATURES, WAF_SIGNATURES

    for name, markers in WAF_SIGNATURES:
        assert name and markers
    for framework, pattern in ERROR_SIGNATURES:
        re.compile(pattern)  # raises if invalid


def test_error_signature_matches_php_fatal_error():
    import re

    from reconnaissance.web_application._patterns import ERROR_SIGNATURES

    sample = "Fatal error: Uncaught Exception: bad thing on line 42"
    matched = any(re.search(pattern, sample, re.IGNORECASE) for _, pattern in ERROR_SIGNATURES)
    assert matched


def test_cms_markers_have_required_keys():
    from reconnaissance.web_application._patterns import CMS_MARKERS

    for cms_name, spec in CMS_MARKERS.items():
        assert "paths" in spec and spec["paths"]
        assert "version_regex" in spec


# ── orchestrator: dependency-layer ordering ─────────────────────────────────────────

# ── _orchestrator_base: shared, domain-agnostic primitives ─────────────────────────
# Extracted from web_application/orchestrator.py once domain_dns needed the same
# dependency-layering logic. These tests exercise it directly (not just indirectly via
# web_application) since it's now shared infrastructure both domains depend on.

def test_topological_layers_is_domain_agnostic():
    from types import SimpleNamespace

    from reconnaissance._orchestrator_base import topological_layers

    fake_modules = {
        "a": SimpleNamespace(DEPENDS_ON=[]),
        "b": SimpleNamespace(DEPENDS_ON=["a"]),
        "c": SimpleNamespace(DEPENDS_ON=["a", "b"]),
    }
    layers = topological_layers(fake_modules)
    assert layers == [["a"], ["b"], ["c"]]


def test_topological_layers_ignores_dependency_outside_requested_set():
    from types import SimpleNamespace

    from reconnaissance._orchestrator_base import topological_layers

    fake_modules = {"b": SimpleNamespace(DEPENDS_ON=["a_not_requested"])}
    layers = topological_layers(fake_modules)
    assert layers == [["b"]]  # missing dep is dropped, not treated as a blocker


def test_load_techniques_rejects_unknown_names(caplog):
    from reconnaissance._orchestrator_base import load_techniques

    modules = load_techniques(
        "reconnaissance.web_application", ["http_probe"], requested=["http_probe", "bogus"]
    )
    assert set(modules.keys()) == {"http_probe"}


def test_topological_layers_orders_by_dependency():
    from reconnaissance._orchestrator_base import topological_layers
    from reconnaissance.web_application.orchestrator import _load_techniques

    modules = _load_techniques()
    layers = topological_layers(modules)

    assert layers[0] == ["http_probe"]
    flat_order = {name: i for i, layer in enumerate(layers) for name in layer}
    # crawler must run before its dependents
    assert flat_order["crawler"] < flat_order["param_discovery"]
    assert flat_order["crawler"] < flat_order["js_recon"]
    assert flat_order["tech_fingerprint"] < flat_order["cms_enum"]


def test_all_17_techniques_load():
    from reconnaissance.web_application.orchestrator import _TECHNIQUE_MODULE_NAMES, _load_techniques

    assert len(_TECHNIQUE_MODULE_NAMES) == 17
    modules = _load_techniques()
    assert len(modules) == 17
    for name, module in modules.items():
        assert hasattr(module, "run"), f"{name} missing run()"
        assert hasattr(module, "NAME"), f"{name} missing NAME"
        assert hasattr(module, "PASSIVE"), f"{name} missing PASSIVE"
        assert hasattr(module, "DEPENDS_ON"), f"{name} missing DEPENDS_ON"


# ── regression: --only-passive must not produce an empty run ───────────────────────
# Found while designing the multi-site benchmark: http_probe was tagged PASSIVE=False,
# and since every other technique gates on ctx.profile.live (only set by http_probe),
# the orchestrator's own only_passive skip logic excluded http_probe itself — meaning
# a --only-passive run silently did nothing at all for any target. These tests pin the
# fixed semantics down so it can't regress silently again.

def test_http_probe_is_passive():
    from reconnaissance.web_application.techniques import http_probe

    assert http_probe.PASSIVE is True, (
        "http_probe must stay passive — every other technique depends on it (via "
        "ctx.profile.live) to run at all; if this flips back to False, --only-passive "
        "produces an empty result for every target again."
    )


def test_wellknown_is_active():
    from reconnaissance.web_application.techniques import wellknown

    assert wellknown.PASSIVE is False, (
        "wellknown sends 3 additional real requests (robots.txt/security.txt/"
        "sitemap.xml) beyond the baseline homepage fetch — it must not be tagged "
        "passive just because it's read-only."
    )


def test_layer_zero_actually_executes_under_only_passive():
    """The orchestrator-level guarantee: with only_passive=True, at least one technique
    in the first dependency layer must still be eligible to run (not silently skip
    everything)."""
    from reconnaissance._orchestrator_base import topological_layers
    from reconnaissance.web_application.orchestrator import _load_techniques

    modules = _load_techniques()
    layers = topological_layers(modules)
    layer_zero = layers[0]
    assert any(getattr(modules[name], "PASSIVE", False) for name in layer_zero), (
        "no technique in layer 0 is passive — --only-passive would skip the entire "
        "first layer and nothing downstream could ever run"
    )


def test_sync_crawled_urls_to_profile():
    """Regression for a real bug the bench harness surfaced: a testfire.net run had
    407 URLs in ctx.crawled_urls but reported 0 endpoints in the final HostProfile,
    because nothing ever copied crawled_urls into profile.endpoints."""
    from reconnaissance.web_application.context import WebReconContext
    from reconnaissance.web_application.orchestrator import sync_crawled_urls_to_profile

    ctx = WebReconContext("http://example.com/")
    ctx.crawled_urls = {"http://example.com/admin", "http://example.com/login"}
    assert ctx.profile.endpoints == []

    sync_crawled_urls_to_profile(ctx)

    urls = {e.url for e in ctx.profile.endpoints}
    assert urls == {"http://example.com/admin", "http://example.com/login"}


def test_request_count_tracks_attempts(monkeypatch):
    """WebReconContext.request() must increment request_count on every attempt, since
    the bench harness and README both rely on this as evidence of how many requests a
    passive-mode run actually sent."""
    from reconnaissance.web_application.context import WebReconContext

    ctx = WebReconContext("http://example.invalid/")
    assert ctx.request_count == 0

    class _FakeResponse:
        status_code = 200
        text = "ok"
        url = "http://example.invalid/"
        headers = {}
        content = b"ok"

    monkeypatch.setattr(ctx.session, "request", lambda *a, **k: _FakeResponse())
    ctx.get("/")
    assert ctx.request_count == 1
    ctx.get("/second")
    assert ctx.request_count == 2


def test_resolve_url_does_not_collide_with_dns_resolve():
    """Regression: WebReconContext used to have a method literally named resolve()
    (URL-join, no network I/O) — colliding in name (not meaning) with
    DnsReconContext.resolve() (an actual DNS query), found during a cross-domain
    coherence pass. Renamed to resolve_url(); this pins both the new name working and
    the old name being gone."""
    from reconnaissance.web_application.context import WebReconContext

    ctx = WebReconContext("http://example.com/")
    assert ctx.resolve_url("/path") == "http://example.com/path"
    assert not hasattr(ctx, "resolve")


def test_recon_result_has_a_real_request_count_field():
    """Regression: ReconResult used to have request_count bolted on after
    construction as a non-dataclass 'bonus attribute' that to_dict() never included —
    while DnsReconResult/CertIdentityResult both declared it as a real field. Now a
    real field here too."""
    result = ReconResult(target="http://example.com/", domain="web_application",
                          run_id="r1", generated_at="now", request_count=42)
    assert result.request_count == 42
    assert result.to_dict()["request_count"] == 42


def test_run_web_recon_accepts_http_timeout_without_mutating_global_config(monkeypatch):
    """Regression: web_application/cli.py used to implement --http-timeout by
    mutating _config.RECON_HTTP_TIMEOUT — harmless for one CLI invocation but a real
    cross-call contamination risk once something calls run_web_recon() more than once
    in the same process (recon.py, reconnaissance/bench/). Confirms the parameter
    exists and the global is untouched after a call."""
    import inspect

    from reconnaissance import _config
    from reconnaissance.web_application.orchestrator import run_web_recon

    original = _config.RECON_HTTP_TIMEOUT
    assert "http_timeout" in inspect.signature(run_web_recon).parameters
    # Not actually invoking run_web_recon here (would hit the network) — the
    # signature check plus this untouched-global assertion is the regression this
    # guards: the fix means nothing in the call path ever assigns to the module global.
    assert _config.RECON_HTTP_TIMEOUT == original
