"""Unit tests for reconnaissance/domain_dns/. Pure logic only — no network calls, no
external tool invocations, no real DNS resolution. See
reconnaissance/domain_dns/README.md for what this module does."""
from reconnaissance.domain_dns._patterns import (
    DKIM_SELECTOR_CANDIDATES, DMARC_PREFIX, SPF_PREFIX, SPF_WEAK_MARKERS,
    TAKEOVER_SIGNATURES,
)
from reconnaissance.domain_dns.models import DnsReconResult, DomainProfile, SubdomainRecord
from reconnaissance.models import Finding
from reconnaissance.tools.catalog import TECHNIQUE_TOOLS, TOOLS


# ── models: dataclass -> dict cleaning and aggregate views ──────────────────────────

def test_subdomain_record_to_dict_omits_empty_fields():
    rec = SubdomainRecord(name="www.example.com", source="crt.sh")
    d = rec.to_dict()
    assert d["name"] == "www.example.com"
    assert "ips" not in d  # empty list dropped
    assert "cname" not in d  # empty string dropped


def test_domain_profile_to_dict_nests_children():
    profile = DomainProfile(domain="example.com")
    profile.subdomains.append(SubdomainRecord(name="www.example.com", source="crt.sh", ips=["1.2.3.4"]))
    profile.findings.append(Finding(technique="dns_records", title="No DMARC record found"))
    d = profile.to_dict()
    assert d["subdomains"][0]["name"] == "www.example.com"
    assert d["findings"][0]["title"] == "No DMARC record found"


def test_dns_recon_result_aggregate_views():
    profile = DomainProfile(domain="example.com")
    profile.subdomains.append(SubdomainRecord(name="www.example.com", source="crt.sh"))
    profile.subdomains.append(SubdomainRecord(name="api.example.com", source="bruteforce"))
    profile.findings.append(Finding(technique="takeover", title="Confirmed subdomain takeover: GitHub Pages", severity="high"))
    result = DnsReconResult(target="example.com", domain="domain_dns", run_id="r1",
                             generated_at="now", profile=profile, query_count=42)
    assert result.subdomain_names == ["www.example.com", "api.example.com"]
    assert len(result.all_findings) == 1
    assert result.to_dict()["query_count"] == 42


# ── context: DnsReconContext discovered-state accumulators ─────────────────────────

def test_add_subdomain_dedups_and_merges():
    from reconnaissance.domain_dns.context import DnsReconContext

    ctx = DnsReconContext("example.com")
    ctx.add_subdomain("www.example.com", source="crt.sh", ips=["1.1.1.1"])
    ctx.add_subdomain("www.example.com", source="bruteforce", ips=["2.2.2.2"])  # same name, more IPs

    names = ctx.get_subdomain_names()
    assert names == ["www.example.com"]
    merged = ctx.profile.subdomains[0]
    assert set(merged.ips) == {"1.1.1.1", "2.2.2.2"}
    assert merged.source == "crt.sh"  # first source wins, doesn't get overwritten


def test_add_subdomain_normalizes_case_and_trailing_dot():
    from reconnaissance.domain_dns.context import DnsReconContext

    ctx = DnsReconContext("example.com")
    ctx.add_subdomain("WWW.Example.com.")
    assert ctx.get_subdomain_names() == ["www.example.com"]


def test_dns_resolve_is_not_scope_guarded(monkeypatch):
    """Regression: ctx.resolve() must never scope-check the queried name — DNS
    resolution is always mediated by a third-party resolver, never a direct request to
    the target's own infrastructure. Found via a real run: reverse_dns's PTR lookup on
    a discovered IP was incorrectly blocked because '117.137.61.65.in-addr.arpa' isn't
    part of the target's own scope — it was never supposed to be scope-checked at all.
    Mocks the resolver so this stays network-free while still confirming resolve()
    reaches the query step (query_count increments) for a name ctx.scope would have
    rejected, proving the scope guard isn't consulted."""
    from reconnaissance.domain_dns.context import DnsReconContext

    ctx = DnsReconContext("example.com")
    out_of_scope_name = "1.2.3.4.in-addr.arpa"
    assert ctx.scope.is_in_scope(out_of_scope_name) is False  # confirms it WOULD be rejected if checked

    monkeypatch.setattr(ctx.resolver, "resolve", lambda name, rdtype: [])

    ctx.resolve(out_of_scope_name, "PTR")
    assert ctx.query_count == 1  # reached the query step — scope guard did not short-circuit it


def test_record_query_is_thread_safe_increment():
    """Regression: whois_lookup.py's RDAP/socket calls and takeover.py's HTTP
    verification do their own network I/O outside ctx.resolve(), so query_count
    previously never reflected them — a real undercount found during a coherence pass.
    record_query() (mirroring CertReconContext's method of the same name) fixes it."""
    from reconnaissance.domain_dns.context import DnsReconContext

    ctx = DnsReconContext("example.com")
    assert ctx.query_count == 0
    ctx.record_query()
    ctx.record_query()
    assert ctx.query_count == 2


def test_docstring_does_not_falsely_claim_zone_transfer_is_scope_guarded():
    """Regression: the resolve() docstring used to assert zone_transfer.py
    scope-guards its AXFR attempts, which was never true (confirmed via grep — no
    ctx.scope reference exists there). Pins the corrected wording so it can't quietly
    drift back to making a false claim about the code."""
    from reconnaissance.domain_dns.context import DnsReconContext

    doc = DnsReconContext.resolve.__doc__
    assert "guarded separately in techniques/zone_transfer.py" not in doc
    assert "inherently in-scope" in doc


# ── _patterns: takeover signatures and SPF/DMARC parsing constants ─────────────────

def test_takeover_signatures_well_formed():
    seen_names = set()
    for name, suffixes, marker in TAKEOVER_SIGNATURES:
        assert name not in seen_names, f"duplicate takeover signature name: {name}"
        seen_names.add(name)
        assert suffixes, f"{name} has no CNAME suffixes"
        assert marker is None or isinstance(marker, str)


def test_takeover_signatures_cover_major_providers():
    names = {s[0] for s in TAKEOVER_SIGNATURES}
    for expected in ("GitHub Pages", "AWS S3", "Heroku", "Azure"):
        assert expected in names


def test_spf_weak_markers_exclude_hard_fail():
    assert "-all" not in SPF_WEAK_MARKERS  # hard fail is the strict/correct policy
    assert "~all" in SPF_WEAK_MARKERS      # soft fail is weaker, worth flagging


def test_spf_dmarc_prefixes():
    assert SPF_PREFIX == "v=spf1"
    assert DMARC_PREFIX == "v=DMARC1"
    assert len(DKIM_SELECTOR_CANDIDATES) > 0


# ── dns_records technique: TXT quote-stripping (a real bug found via live testing) ──

def test_strip_txt_quotes_unwraps_dig_and_dnspython_output():
    """Regression: both `dig +short` and dnspython render TXT records with literal
    wrapping quotes (a TXT record is logically a character-string). Found via a real
    run against testfire.net: its SPF record was clearly present in raw TXT data but
    _parse_spf()'s startswith("v=spf1") check silently failed to match
    '"v=spf1 mx/24 -all"' (leading quote) until this stripping was added."""
    from reconnaissance.domain_dns.techniques.dns_records import _strip_txt_quotes

    assert _strip_txt_quotes(['"v=spf1 mx/24 -all"'], "TXT") == ["v=spf1 mx/24 -all"]
    assert _strip_txt_quotes(["203.0.113.1"], "A") == ["203.0.113.1"]  # non-TXT untouched


def test_parse_spf_matches_after_quote_stripping():
    from reconnaissance.domain_dns.techniques.dns_records import _parse_spf

    result = _parse_spf(["v=spf1 mx/24 -all"])
    assert result["record"] == "v=spf1 mx/24 -all"
    assert result["weak_markers"] == []


def test_parse_spf_flags_weak_policy():
    from reconnaissance.domain_dns.techniques.dns_records import _parse_spf

    result = _parse_spf(["v=spf1 include:_spf.example.com ~all"])
    assert "~all" in result["weak_markers"]


# ── wildcard calibration (subdomain_enum_active / permutation) ─────────────────────

def test_is_wildcard_match():
    from reconnaissance.domain_dns.techniques.subdomain_enum_active import _is_wildcard_match

    assert _is_wildcard_match(["1.2.3.4"], ["1.2.3.4"]) is True
    assert _is_wildcard_match(["5.6.7.8"], ["1.2.3.4"]) is False
    assert _is_wildcard_match(["1.2.3.4"], []) is False  # no wildcard detected -> never a "match"


# ── permutation generator ───────────────────────────────────────────────────────────

def test_generate_candidates_produces_affixed_variants():
    from reconnaissance.domain_dns.techniques.permutation import _generate_candidates

    candidates = _generate_candidates(["app.example.com"], "example.com")
    assert "dev-app.example.com" in candidates
    assert "app-dev.example.com" in candidates
    assert all(c.endswith("example.com") for c in candidates)


def test_generate_candidates_handles_root_domain_seed():
    from reconnaissance.domain_dns.techniques.permutation import _generate_candidates

    candidates = _generate_candidates(["example.com"], "example.com")
    assert candidates == []  # label is empty after stripping the root domain — nothing to mutate


# ── takeover signature matching ─────────────────────────────────────────────────────

def test_match_signature_detects_known_provider():
    from reconnaissance.domain_dns.techniques.takeover import _match_signature

    assert _match_signature("myproject.github.io") == "GitHub Pages"
    assert _match_signature("myapp.herokuapp.com") == "Heroku"


def test_match_signature_none_for_unknown_cname():
    from reconnaissance.domain_dns.techniques.takeover import _match_signature

    assert _match_signature("mail.example.com") is None


# ── tools/catalog.py: domain_dns entries stay consistent with the shared registry ──

def test_domain_dns_technique_tool_references_exist_in_catalog():
    dns_techniques = [
        "subdomain_enum_passive", "subdomain_enum_active", "permutation", "dns_records",
        "reverse_dns", "whois_lookup", "zone_transfer", "takeover", "wildcard_detect",
    ]
    for technique in dns_techniques:
        assert technique in TECHNIQUE_TOOLS, f"{technique} missing from TECHNIQUE_TOOLS"
        prefs = TECHNIQUE_TOOLS[technique]
        referenced = ([prefs["primary"]] if prefs.get("primary") else []) + prefs.get("alternatives", [])
        for tool_key in referenced:
            assert tool_key in TOOLS, f"{technique} references unknown tool '{tool_key}'"


def test_all_9_domain_dns_techniques_load():
    from reconnaissance.domain_dns.orchestrator import _TECHNIQUE_MODULE_NAMES, _load_techniques

    assert len(_TECHNIQUE_MODULE_NAMES) == 9
    modules = _load_techniques()
    assert len(modules) == 9
    for name, module in modules.items():
        assert hasattr(module, "run"), f"{name} missing run()"
        assert hasattr(module, "NAME"), f"{name} missing NAME"
        assert hasattr(module, "PASSIVE"), f"{name} missing PASSIVE"
        assert hasattr(module, "DEPENDS_ON"), f"{name} missing DEPENDS_ON"


def test_domain_dns_topological_layering():
    from reconnaissance._orchestrator_base import topological_layers
    from reconnaissance.domain_dns.orchestrator import _load_techniques

    modules = _load_techniques()
    layers = topological_layers(modules)
    flat_order = {name: i for i, layer in enumerate(layers) for name in layer}

    assert flat_order["wildcard_detect"] < flat_order["subdomain_enum_active"]
    assert flat_order["subdomain_enum_passive"] < flat_order["permutation"]
    assert flat_order["dns_records"] < flat_order["zone_transfer"]


def test_only_4_layer_zero_techniques_are_all_passive():
    """Layer 0 has no analogue to the http_probe bug (nothing downstream is gated on
    a single active technique) but this pins the expected passive/active split so a
    future edit can't silently break --only-passive the same way it did for
    web_application."""
    from reconnaissance._orchestrator_base import topological_layers
    from reconnaissance.domain_dns.orchestrator import _load_techniques

    modules = _load_techniques()
    layers = topological_layers(modules)
    layer_zero_passive = {n: modules[n].PASSIVE for n in layers[0]}
    assert layer_zero_passive == {
        "dns_records": True, "subdomain_enum_passive": True,
        "whois_lookup": True, "wildcard_detect": False,
    }
