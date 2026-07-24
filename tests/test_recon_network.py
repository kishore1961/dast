"""Unit tests for reconnaissance/network_infrastructure/. Pure logic only — no network
calls, no external tool invocations, no real sockets/scans. See
reconnaissance/network_infrastructure/README.md for what this module does."""
from unittest.mock import patch

import pytest

from reconnaissance.models import Finding
from reconnaissance.network_infrastructure._patterns import (
    CDN_ASN_SIGNATURES, CDN_ORG_NAME_MARKERS, CLOUD_ORG_PATTERNS, COMMON_UDP_PORTS,
    TOP_100_TCP_PORTS, TTL_OS_SIGNATURES,
)
from reconnaissance.network_infrastructure.models import (
    HostNetworkProfile, NetworkReconResult, PortResult,
)
from reconnaissance.tools.catalog import TECHNIQUE_TOOLS, TOOLS
from reconnaissance.tools.registry import ToolRegistry


# ── models: dataclass -> dict cleaning and aggregate views ──────────────────────────

def test_port_result_to_dict_omits_empty_fields():
    p = PortResult(port=443, protocol="tcp", state="open")
    d = p.to_dict()
    assert d["port"] == 443
    assert "service" not in d  # empty string dropped
    assert "version" not in d


def test_host_network_profile_to_dict_nests_children():
    profile = HostNetworkProfile(host="example.com", ips=["1.2.3.4"])
    profile.ports.append(PortResult(port=80, state="open", service="http"))
    profile.findings.append(Finding(technique="firewall_detect", title="Likely filtered"))
    d = profile.to_dict()
    assert d["ports"][0]["port"] == 80
    assert d["findings"][0]["title"] == "Likely filtered"


def test_network_recon_result_aggregate_views():
    profile = HostNetworkProfile(host="example.com")
    profile.ports.append(PortResult(port=80, state="open"))
    profile.ports.append(PortResult(port=22, state="closed"))
    profile.ports.append(PortResult(port=8080, state="open"))
    result = NetworkReconResult(target="example.com", domain="network_infrastructure", run_id="r1",
                                 generated_at="now", profile=profile, probe_count=17)
    assert result.open_ports == [80, 8080]
    assert result.to_dict()["probe_count"] == 17


# ── context: NetworkReconContext resolution, scope, port merging ───────────────────

def test_record_probe_is_thread_safe_increment():
    from reconnaissance.network_infrastructure.context import NetworkReconContext

    with patch.object(NetworkReconContext, "_resolve_ips", return_value=["93.184.216.34"]):
        ctx = NetworkReconContext("example.com")
    assert ctx.probe_count == 0
    ctx.record_probe()
    ctx.record_probe()
    assert ctx.probe_count == 2


def test_resolve_ips_recognizes_ip_literal():
    from reconnaissance.network_infrastructure.context import NetworkReconContext

    assert NetworkReconContext._resolve_ips("93.184.216.34") == ["93.184.216.34"]


def test_scope_guard_seeded_with_targets_own_ips():
    """The target's own resolved IPs must be in scope (that's the whole point of
    seeding ScopeGuard with them at construction) — but an arbitrary unrelated IP
    must not be, since a port scan/traceroute could otherwise wander onto shared
    infrastructure. See context.py's scoped_ips() docstring."""
    from reconnaissance.network_infrastructure.context import NetworkReconContext

    with patch.object(NetworkReconContext, "_resolve_ips", return_value=["93.184.216.34"]):
        ctx = NetworkReconContext("example.com")
    assert ctx.scope.is_in_scope("93.184.216.34") is True
    assert ctx.scope.is_in_scope("8.8.8.8") is False
    assert ctx.scoped_ips() == ["93.184.216.34"]


def test_scoped_ips_filters_out_of_scope_entries():
    from reconnaissance.network_infrastructure.context import NetworkReconContext

    with patch.object(NetworkReconContext, "_resolve_ips", return_value=["93.184.216.34", "8.8.8.8"]):
        ctx = NetworkReconContext("example.com")
    # 8.8.8.8 was never actually resolved for this target in a real run — this just
    # confirms scoped_ips() would filter it if it somehow ended up in ctx.ips.
    ctx.ips.append("1.1.1.1")
    assert "1.1.1.1" not in ctx.scoped_ips()


def test_add_port_merges_same_port_instead_of_duplicating():
    from reconnaissance.network_infrastructure.context import NetworkReconContext

    with patch.object(NetworkReconContext, "_resolve_ips", return_value=["93.184.216.34"]):
        ctx = NetworkReconContext("example.com")
    ctx.add_port(PortResult(port=80, protocol="tcp", state="open"))
    ctx.add_port(PortResult(port=80, protocol="tcp", state="open", service="http", version="nginx"))

    assert len(ctx.profile.ports) == 1
    merged = ctx.profile.ports[0]
    assert merged.service == "http"
    assert merged.version == "nginx"


def test_get_ports_filters_by_protocol_and_state():
    from reconnaissance.network_infrastructure.context import NetworkReconContext

    with patch.object(NetworkReconContext, "_resolve_ips", return_value=["93.184.216.34"]):
        ctx = NetworkReconContext("example.com")
    ctx.add_port(PortResult(port=80, protocol="tcp", state="open"))
    ctx.add_port(PortResult(port=22, protocol="tcp", state="closed"))
    ctx.add_port(PortResult(port=53, protocol="udp", state="open"))

    assert [p.port for p in ctx.get_ports("tcp", "open")] == [80]
    assert [p.port for p in ctx.get_ports("udp")] == [53]


# ── _patterns: bundled data sanity ──────────────────────────────────────────────────

def test_top_ports_list_is_capped_at_100_and_has_no_duplicates():
    assert len(TOP_100_TCP_PORTS) <= 100
    assert len(TOP_100_TCP_PORTS) == len(set(TOP_100_TCP_PORTS))
    assert 80 in TOP_100_TCP_PORTS and 443 in TOP_100_TCP_PORTS and 22 in TOP_100_TCP_PORTS


def test_common_udp_ports_include_dns_and_ntp():
    assert 53 in COMMON_UDP_PORTS
    assert 123 in COMMON_UDP_PORTS


@pytest.mark.parametrize("ttl,expected_substr", [
    (60, "Linux"),
    (64, "Linux"),
    (110, "Windows"),
    (128, "Windows"),
    (200, "Network gear"),
])
def test_ttl_os_signature_buckets(ttl, expected_substr):
    match = next(label for (lo, hi), label in TTL_OS_SIGNATURES if lo <= ttl <= hi)
    assert expected_substr in match


def test_cdn_asn_signatures_cover_cloudflare_and_akamai():
    assert CDN_ASN_SIGNATURES["13335"] == "Cloudflare"
    assert any("Akamai" == v for v in CDN_ASN_SIGNATURES.values())


def test_cdn_org_name_markers_match_lowercase_substrings():
    assert CDN_ORG_NAME_MARKERS["cloudflare"] == "Cloudflare"
    assert "cloudflare" in "cloudflare, inc.".lower()


@pytest.mark.parametrize("org_string,expected", [
    ("AMAZON-AES - Amazon.com, Inc.", "AWS"),
    ("GOOGLE - Google LLC", "GCP"),
    ("MICROSOFT-CORP-MSN-AS-BLOCK", "Azure"),
    ("RMH-14 - Rackspace Hosting", None),
])
def test_cloud_org_patterns(org_string, expected):
    match = next((provider for pattern, provider in CLOUD_ORG_PATTERNS if pattern.search(org_string)), None)
    assert match == expected


# ── port_scan_tcp: connect-scan classification (mocked sockets, no real network) ────

def test_classify_connect_open_when_connect_ex_returns_zero():
    from reconnaissance.network_infrastructure.techniques.port_scan_tcp import _classify_connect

    with patch("socket.socket") as mock_socket_cls:
        mock_sock = mock_socket_cls.return_value
        mock_sock.connect_ex.return_value = 0
        assert _classify_connect("1.2.3.4", 80, 1.0) == "open"


def test_classify_connect_closed_on_econnrefused():
    import errno

    from reconnaissance.network_infrastructure.techniques.port_scan_tcp import _classify_connect

    with patch("socket.socket") as mock_socket_cls:
        mock_sock = mock_socket_cls.return_value
        mock_sock.connect_ex.return_value = errno.ECONNREFUSED
        assert _classify_connect("1.2.3.4", 81, 1.0) == "closed"


def test_classify_connect_filtered_on_timeout():
    import socket as socket_module

    from reconnaissance.network_infrastructure.techniques.port_scan_tcp import _classify_connect

    with patch("socket.socket") as mock_socket_cls:
        mock_sock = mock_socket_cls.return_value
        mock_sock.connect_ex.side_effect = socket_module.timeout()
        assert _classify_connect("1.2.3.4", 82, 1.0) == "filtered"


# ── port_scan_udp: connected-UDP classification (mocked sockets) ───────────────────

def test_classify_udp_open_when_data_received():
    from reconnaissance.network_infrastructure.techniques.port_scan_udp import _classify_udp

    with patch("socket.socket") as mock_socket_cls:
        mock_sock = mock_socket_cls.return_value
        mock_sock.recv.return_value = b"reply"
        assert _classify_udp("1.2.3.4", 53, 1.0) == "open"


def test_classify_udp_closed_on_connection_refused():
    from reconnaissance.network_infrastructure.techniques.port_scan_udp import _classify_udp

    with patch("socket.socket") as mock_socket_cls:
        mock_sock = mock_socket_cls.return_value
        mock_sock.recv.side_effect = ConnectionRefusedError()
        assert _classify_udp("1.2.3.4", 161, 1.0) == "closed"


def test_classify_udp_open_or_filtered_on_timeout():
    import socket as socket_module

    from reconnaissance.network_infrastructure.techniques.port_scan_udp import _classify_udp

    with patch("socket.socket") as mock_socket_cls:
        mock_sock = mock_socket_cls.return_value
        mock_sock.recv.side_effect = socket_module.timeout()
        assert _classify_udp("1.2.3.4", 123, 1.0) == "open|filtered"


# ── os_fingerprint: TTL bucketing helper ────────────────────────────────────────────

def test_bucket_ttl_matches_signatures():
    from reconnaissance.network_infrastructure.techniques.os_fingerprint import _bucket_ttl

    assert "Linux" in _bucket_ttl(63)
    assert "Windows" in _bucket_ttl(118)


# ── firewall_detect: connect-scan summary heuristic ──────────────────────────────────

def test_summarize_connect_scan_flags_stateful_firewall():
    from reconnaissance.network_infrastructure.context import NetworkReconContext
    from reconnaissance.network_infrastructure.techniques.firewall_detect import _summarize_connect_scan

    with patch.object(NetworkReconContext, "_resolve_ips", return_value=["93.184.216.34"]):
        ctx = NetworkReconContext("example.com")
    ctx.add_port(PortResult(port=443, protocol="tcp", state="open"))
    ctx.add_port(PortResult(port=22, protocol="tcp", state="filtered"))

    summary = _summarize_connect_scan(ctx)
    assert summary["open"] == 1
    assert summary["filtered"] == 1
    assert "stateful firewall" in summary["profile"]


def test_summarize_connect_scan_no_filtering_when_all_respond():
    from reconnaissance.network_infrastructure.context import NetworkReconContext
    from reconnaissance.network_infrastructure.techniques.firewall_detect import _summarize_connect_scan

    with patch.object(NetworkReconContext, "_resolve_ips", return_value=["93.184.216.34"]):
        ctx = NetworkReconContext("example.com")
    ctx.add_port(PortResult(port=443, protocol="tcp", state="open"))
    ctx.add_port(PortResult(port=22, protocol="tcp", state="closed"))

    summary = _summarize_connect_scan(ctx)
    assert "no filtering" in summary["profile"]


# ── cdn_waf_detect / cloud_fingerprint: ASN-string matching (no requests) ──────────

def test_match_asn_cdn_by_asn_number():
    from reconnaissance.network_infrastructure.context import NetworkReconContext
    from reconnaissance.network_infrastructure.techniques.cdn_waf_detect import _match_asn_cdn

    with patch.object(NetworkReconContext, "_resolve_ips", return_value=["104.16.0.1"]):
        ctx = NetworkReconContext("example.com")
    ctx.profile.asn = "13335"
    assert _match_asn_cdn(ctx) == "Cloudflare"


def test_match_asn_cdn_by_org_substring():
    from reconnaissance.network_infrastructure.context import NetworkReconContext
    from reconnaissance.network_infrastructure.techniques.cdn_waf_detect import _match_asn_cdn

    with patch.object(NetworkReconContext, "_resolve_ips", return_value=["1.2.3.4"]):
        ctx = NetworkReconContext("example.com")
    ctx.profile.asn_org = "FASTLY - Fastly, Inc."
    assert _match_asn_cdn(ctx) == "Fastly"


def test_match_asn_cloud_provider():
    from reconnaissance.network_infrastructure.context import NetworkReconContext
    from reconnaissance.network_infrastructure.techniques.cloud_fingerprint import _match_asn_cloud

    with patch.object(NetworkReconContext, "_resolve_ips", return_value=["1.2.3.4"]):
        ctx = NetworkReconContext("example.com")
    ctx.profile.asn_org = "AMAZON-02 - Amazon.com, Inc."
    assert _match_asn_cloud(ctx) == "AWS"


# ── tools/catalog.py: network_infrastructure entries stay consistent ───────────────

def test_network_technique_tool_references_exist_in_catalog():
    network_techniques = [
        "asn_lookup", "port_scan_tcp", "port_scan_udp", "service_fingerprint",
        "os_fingerprint", "traceroute", "cdn_waf_detect", "cloud_fingerprint",
        "firewall_detect", "tls_inspect", "exposure_search",
    ]
    for technique in network_techniques:
        assert technique in TECHNIQUE_TOOLS, f"{technique} missing from TECHNIQUE_TOOLS"
        prefs = TECHNIQUE_TOOLS[technique]
        referenced = ([prefs["primary"]] if prefs.get("primary") else []) + prefs.get("alternatives", [])
        for tool_key in referenced:
            assert tool_key in TOOLS, f"{technique} references unknown tool '{tool_key}'"


def test_api_type_tools_declare_env_keys():
    for key in ("shodan_api", "censys_api"):
        assert TOOLS[key]["type"] == "api"
        assert TOOLS[key].get("env_keys"), f"{key} must declare env_keys"


def test_registry_is_available_for_api_tool_checks_env_not_path(monkeypatch):
    monkeypatch.delenv("RECON_SHODAN_API_KEY", raising=False)
    registry = ToolRegistry()
    assert registry.is_available("shodan_api") is False

    monkeypatch.setenv("RECON_SHODAN_API_KEY", "dummy-key")
    registry2 = ToolRegistry()  # fresh instance, uncached
    assert registry2.is_available("shodan_api") is True


def test_registry_run_refuses_api_tools():
    registry = ToolRegistry()
    result = registry.run("shodan_api", ["irrelevant"])
    assert result.ok is False
    assert "API tool" in result.error


# ── orchestrator: all 11 techniques load and layer correctly ───────────────────────

def test_all_11_network_techniques_load():
    from reconnaissance.network_infrastructure.orchestrator import _TECHNIQUE_MODULE_NAMES, _load_techniques

    assert len(_TECHNIQUE_MODULE_NAMES) == 11
    modules = _load_techniques()
    assert len(modules) == 11
    for name, module in modules.items():
        assert hasattr(module, "run"), f"{name} missing run()"
        assert hasattr(module, "NAME"), f"{name} missing NAME"
        assert hasattr(module, "PASSIVE"), f"{name} missing PASSIVE"
        assert hasattr(module, "DEPENDS_ON"), f"{name} missing DEPENDS_ON"


def test_network_topological_layering_matches_the_plan():
    from reconnaissance._orchestrator_base import topological_layers
    from reconnaissance.network_infrastructure.orchestrator import _load_techniques

    modules = _load_techniques()
    layers = topological_layers(modules)
    flat_order = {name: i for i, layer in enumerate(layers) for name in layer}

    # Layer-1-dependent techniques must come strictly after their dependency.
    assert flat_order["port_scan_tcp"] < flat_order["service_fingerprint"]
    assert flat_order["port_scan_tcp"] < flat_order["firewall_detect"]
    assert flat_order["port_scan_tcp"] < flat_order["tls_inspect"]
    assert flat_order["asn_lookup"] < flat_order["cdn_waf_detect"]
    assert flat_order["asn_lookup"] < flat_order["cloud_fingerprint"]


def test_layer_zero_includes_passive_techniques_for_only_passive_mode():
    """Same guard as domain_dns's/certificates_identity's equivalent test:
    --only-passive must not skip the entire first layer, or nothing downstream
    (cdn_waf_detect/cloud_fingerprint depend on asn_lookup, tls_inspect depends on
    port_scan_tcp) could ever run."""
    from reconnaissance._orchestrator_base import topological_layers
    from reconnaissance.network_infrastructure.orchestrator import _load_techniques

    modules = _load_techniques()
    layers = topological_layers(modules)
    assert any(getattr(modules[name], "PASSIVE", False) for name in layers[0])


def test_passive_active_split_matches_the_readme_table():
    from reconnaissance.network_infrastructure.techniques import (
        asn_lookup, cdn_waf_detect, cloud_fingerprint, exposure_search, firewall_detect,
        os_fingerprint, port_scan_tcp, port_scan_udp, service_fingerprint, tls_inspect,
        traceroute,
    )

    assert asn_lookup.PASSIVE is True
    assert cloud_fingerprint.PASSIVE is True
    assert exposure_search.PASSIVE is True
    assert cdn_waf_detect.PASSIVE is True  # gated internally on ctx.only_passive, see its module docstring
    assert tls_inspect.PASSIVE is True  # same gating pattern

    assert port_scan_tcp.PASSIVE is False
    assert port_scan_udp.PASSIVE is False
    assert service_fingerprint.PASSIVE is False
    assert os_fingerprint.PASSIVE is False
    assert traceroute.PASSIVE is False
    assert firewall_detect.PASSIVE is False


# ── cli.py: argument parsing ─────────────────────────────────────────────────────────

def test_cli_requires_at_least_one_target():
    from reconnaissance.network_infrastructure.cli import main

    # No --target/--hosts: _collect_targets() returns [], and main() calls
    # parser.error(...), which argparse implements via SystemExit(2).
    with pytest.raises(SystemExit):
        main([])


def test_collect_targets_merges_repeatable_and_comma_separated():
    from reconnaissance.network_infrastructure.cli import _collect_targets, build_arg_parser

    parser = build_arg_parser()
    args = parser.parse_args(["--target", "a.com", "--hosts", "b.com,c.com"])
    assert _collect_targets(args) == ["a.com", "b.com", "c.com"]
