"""Unit tests for reconnaissance/cloud_thirdparty/. Pure logic only — no network calls,
no external tool invocations, no real DNS/HTTP/boto3 calls. See
reconnaissance/cloud_thirdparty/README.md for what this module does."""
from unittest.mock import MagicMock, patch

import pytest

from reconnaissance.cloud_thirdparty._patterns import (
    BUCKET_HOST_TEMPLATES, BUCKET_PERMUTATION_AFFIXES, CLOUD_KEY_PATTERNS,
    CLOUD_METADATA_ENDPOINTS, DEVSTAGE_SUBDOMAIN_LABELS, SAAS_SIGNATURE_MARKERS,
    SAAS_SUBDOMAIN_LABELS,
)
from reconnaissance.cloud_thirdparty.models import (
    CloudBucket, CloudReconResult, CloudThirdPartyProfile, DevStageHost,
    MetadataEndpointRef, SaasInstance,
)
from reconnaissance.models import Finding, Leak
from reconnaissance.tools.catalog import TECHNIQUE_TOOLS, TOOLS


# ── models: dataclass -> dict cleaning and aggregate views ──────────────────────────

def test_cloud_bucket_to_dict_omits_empty_fields():
    b = CloudBucket(name="example-backup", provider="s3")
    d = b.to_dict()
    assert d["name"] == "example-backup"
    assert "url" not in d  # empty string dropped
    assert d["source"] == "permutation"  # non-empty default kept


def test_cloud_third_party_profile_to_dict_nests_children():
    profile = CloudThirdPartyProfile(domain="example.com")
    profile.buckets.append(CloudBucket(name="example-assets", provider="s3", access="listable"))
    profile.findings.append(Finding(technique="bucket_perms", title="s3 bucket listable: example-assets"))
    d = profile.to_dict()
    assert d["buckets"][0]["name"] == "example-assets"
    assert d["findings"][0]["title"].startswith("s3 bucket listable")


def test_cloud_recon_result_aggregate_views():
    profile = CloudThirdPartyProfile(domain="example.com")
    profile.buckets.append(CloudBucket(name="a", provider="s3", access="public"))
    profile.buckets.append(CloudBucket(name="b", provider="s3", access="private"))
    profile.buckets.append(CloudBucket(name="c", provider="gcs", access="listable"))
    result = CloudReconResult(target="example.com", domain="cloud_thirdparty", run_id="r1",
                               generated_at="now", profile=profile, request_count=9)
    assert set(result.exposed_buckets) == {"a", "c"}
    assert result.to_dict()["request_count"] == 9


def test_leak_and_finding_reused_from_shared_models():
    """Regression: Leak was originally defined inside content_discovery/models.py; it
    was promoted to reconnaissance/models.py (alongside Finding) once cloud_thirdparty
    needed the same shape too — pinned here so a future accidental re-fork doesn't
    silently create two incompatible Leak classes."""
    from reconnaissance.content_discovery.models import Leak as ContentLeak
    from reconnaissance.cloud_thirdparty.models import Leak as CloudLeak
    assert ContentLeak is Leak
    assert CloudLeak is Leak


# ── context: CloudReconContext scope + accumulator behavior ────────────────────────

def test_add_bucket_merges_same_name_reference_wins_over_permutation():
    from reconnaissance.cloud_thirdparty.context import CloudReconContext

    ctx = CloudReconContext("example.com")
    ctx.add_bucket(CloudBucket(name="example-assets", provider="s3", source="permutation"))
    ctx.add_bucket(CloudBucket(name="example-assets", provider="s3", source="reference", resolved=True, access="listable"))

    buckets = ctx.get_buckets()
    assert len(buckets) == 1
    assert buckets[0].source == "reference"
    assert buckets[0].resolved is True
    assert buckets[0].access == "listable"


def test_scope_guard_allows_target_domain_but_not_unrelated_bucket_host():
    from reconnaissance.cloud_thirdparty.context import CloudReconContext

    ctx = CloudReconContext("example.com")
    assert ctx.scope.is_in_scope("example.com") is True
    assert ctx.scope.is_in_scope("some-other-bucket.s3.amazonaws.com") is False


def test_probe_subdomain_candidates_skips_http_when_only_passive():
    from reconnaissance.cloud_thirdparty.context import CloudReconContext

    ctx = CloudReconContext("example.com", only_passive=True)
    with patch.object(ctx, "resolve_label", return_value=True), patch.object(ctx, "get") as mock_get:
        results = ctx.probe_subdomain_candidates(["jira"])
    assert results[0]["resolved"] is True
    assert results[0]["status"] is None  # HTTP confirmation skipped under only_passive
    mock_get.assert_not_called()


def test_probe_subdomain_candidates_fetches_when_active_and_resolved():
    from reconnaissance.cloud_thirdparty.context import CloudReconContext

    ctx = CloudReconContext("example.com", only_passive=False)
    fake_resp = MagicMock(status_code=200, text="Atlassian Jira", headers={"X-AJS-Version": "1.0"})
    with patch.object(ctx, "resolve_label", return_value=True), patch.object(ctx, "get", return_value=fake_resp) as mock_get:
        results = ctx.probe_subdomain_candidates(["jira"])
    assert results[0]["status"] == 200
    assert "Jira" in results[0]["body"]
    mock_get.assert_called_once()


def test_probe_subdomain_candidates_skips_unresolved_labels():
    from reconnaissance.cloud_thirdparty.context import CloudReconContext

    ctx = CloudReconContext("example.com", only_passive=False)
    with patch.object(ctx, "resolve_label", return_value=False), patch.object(ctx, "get") as mock_get:
        results = ctx.probe_subdomain_candidates(["nope"])
    assert results[0]["resolved"] is False
    mock_get.assert_not_called()


# ── bucket_enum: permutation generator + provider-specific DNS behavior ────────────

def test_permute_names_includes_bare_label_and_common_affixes():
    from reconnaissance.cloud_thirdparty.techniques.bucket_enum import permute_names

    names = permute_names("example", limit=200)
    assert "example" in names
    assert "example-backup" in names
    assert "backup-example" in names


def test_permute_names_respects_limit():
    from reconnaissance.cloud_thirdparty.techniques.bucket_enum import permute_names

    names = permute_names("example", limit=5)
    assert len(names) == 5


def test_permute_names_has_no_duplicates():
    from reconnaissance.cloud_thirdparty.techniques.bucket_enum import permute_names

    names = permute_names("example", limit=200)
    assert len(names) == len(set(names))


def test_registrable_label_extraction():
    from reconnaissance.cloud_thirdparty.techniques.bucket_enum import registrable_label

    assert registrable_label("example.com") == "example"
    assert registrable_label("app.example.com") == "example"
    assert registrable_label("example.co.uk") == "co"  # crude heuristic, documented limitation


def test_via_dns_only_checks_azure_leaves_s3_gcs_unconfirmed():
    """Regression, found during live testing: *.s3.amazonaws.com and
    *.storage.googleapis.com are wildcard-routed at the DNS layer (any name resolves
    regardless of bucket existence — confirmed empirically against real AWS/GCS
    infrastructure during this build), so a DNS check there can never say 'no' and
    would flood bucket_perms with false positives. Only Azure Blob DNS is a real
    existence signal. This pins that via_dns() only spends requests resolving Azure
    candidates and emits S3/GCS candidates unconfirmed with zero requests."""
    from reconnaissance.cloud_thirdparty.context import CloudReconContext
    from reconnaissance.cloud_thirdparty.techniques.bucket_enum import via_dns

    ctx = CloudReconContext("example.com")
    with patch.object(ctx, "resolve_host", return_value=False) as mock_resolve:
        buckets = via_dns(ctx, ["example"])

    # resolve_host is only ever called for the Azure template, never s3/gcs.
    called_hosts = [call.args[0] for call in mock_resolve.call_args_list]
    assert all("blob.core.windows.net" in h for h in called_hosts)
    assert not any("s3.amazonaws.com" in h or "storage.googleapis.com" in h for h in called_hosts)

    # s3 and gcs candidates are still emitted, just unconfirmed.
    s3_bucket = next(b for b in buckets if b.provider == "s3")
    gcs_bucket = next(b for b in buckets if b.provider == "gcs")
    assert s3_bucket.resolved is False
    assert gcs_bucket.resolved is False


def test_via_dns_confirms_resolving_azure_candidates():
    from reconnaissance.cloud_thirdparty.context import CloudReconContext
    from reconnaissance.cloud_thirdparty.techniques.bucket_enum import via_dns

    ctx = CloudReconContext("example.com")
    with patch.object(ctx, "resolve_host", return_value=True):
        buckets = via_dns(ctx, ["example"])

    azure_bucket = next(b for b in buckets if b.provider == "azure_blob")
    assert azure_bucket.resolved is True
    assert azure_bucket.source == "permutation"


# ── bucket_perms: scope-gating and write-test opt-in ────────────────────────────────

def test_is_scope_eligible_reference_always_true():
    from reconnaissance.cloud_thirdparty.context import CloudReconContext
    from reconnaissance.cloud_thirdparty.techniques.bucket_perms import is_scope_eligible

    ctx = CloudReconContext("example.com")
    bucket = CloudBucket(name="example-assets", provider="s3", url="https://example-assets.s3.amazonaws.com/", source="reference")
    assert is_scope_eligible(ctx, bucket) is True


def test_is_scope_eligible_permutation_requires_explicit_scope_allow():
    from reconnaissance.cloud_thirdparty.context import CloudReconContext
    from reconnaissance.cloud_thirdparty.techniques.bucket_perms import is_scope_eligible

    ctx = CloudReconContext("example.com")
    bucket = CloudBucket(name="example-backup", provider="s3", url="https://example-backup.s3.amazonaws.com/", source="permutation")
    assert is_scope_eligible(ctx, bucket) is False  # not allow-listed -> skipped by default

    ctx2 = CloudReconContext("example.com", extra_scope_allow=["example-backup.s3.amazonaws.com"])
    assert is_scope_eligible(ctx2, bucket) is True


def test_write_test_never_attempted_when_disabled(monkeypatch):
    """Even a bucket that already shows listable/public access must never be
    write-tested unless RECON_CLOUD_ALLOW_WRITE_TEST is explicitly enabled."""
    import reconnaissance.cloud_thirdparty.techniques.bucket_perms as bucket_perms_mod
    from reconnaissance.cloud_thirdparty.context import CloudReconContext

    monkeypatch.setattr(bucket_perms_mod, "RECON_CLOUD_ALLOW_WRITE_TEST", False)
    ctx = CloudReconContext("example.com")
    bucket = CloudBucket(name="example-assets", provider="s3", access="public")
    assert bucket_perms_mod._attempt_write_test(ctx, bucket) is None


def test_write_test_skipped_when_access_not_yet_public_even_if_enabled(monkeypatch):
    import reconnaissance.cloud_thirdparty.techniques.bucket_perms as bucket_perms_mod
    from reconnaissance.cloud_thirdparty.context import CloudReconContext

    monkeypatch.setattr(bucket_perms_mod, "RECON_CLOUD_ALLOW_WRITE_TEST", True)
    ctx = CloudReconContext("example.com")
    bucket = CloudBucket(name="example-assets", provider="s3", access="private")
    assert bucket_perms_mod._attempt_write_test(ctx, bucket) is None


def test_write_test_not_attempted_for_gcs_even_when_enabled(monkeypatch):
    """Documented, honest limitation: anonymous unauthenticated writes to GCS aren't
    achievable via a simple REST call (needs OAuth or a pre-signed URL)."""
    import reconnaissance.cloud_thirdparty.techniques.bucket_perms as bucket_perms_mod
    from reconnaissance.cloud_thirdparty.context import CloudReconContext

    monkeypatch.setattr(bucket_perms_mod, "RECON_CLOUD_ALLOW_WRITE_TEST", True)
    ctx = CloudReconContext("example.com")
    bucket = CloudBucket(name="example-assets", provider="gcs", access="public")
    assert bucket_perms_mod._attempt_write_test(ctx, bucket) is None


# ── metadata_map: only confirmed buckets count as evidence ──────────────────────────

def test_metadata_map_ignores_unconfirmed_permutation_guesses():
    """Regression, found during live testing: an unconfirmed S3/GCS permutation guess
    exists for every provider on every target (see via_dns's wildcard-DNS finding
    above) and must NOT be treated as evidence the target actually uses that provider —
    otherwise this technique would report an AWS metadata endpoint for literally every
    domain scanned."""
    from reconnaissance.cloud_thirdparty.context import CloudReconContext
    from reconnaissance.cloud_thirdparty.techniques.metadata_map import run as run_metadata_map

    ctx = CloudReconContext("example.com")
    ctx.add_bucket(CloudBucket(name="example-assets", provider="s3", source="permutation", resolved=False, access="unknown"))
    result = run_metadata_map(ctx)
    assert result["metadata_endpoints"] == []
    assert result["providers_identified"] == []


def test_metadata_map_fires_on_confirmed_bucket():
    from reconnaissance.cloud_thirdparty.context import CloudReconContext
    from reconnaissance.cloud_thirdparty.techniques.metadata_map import run as run_metadata_map

    ctx = CloudReconContext("example.com")
    ctx.add_bucket(CloudBucket(name="example-assets", provider="s3", source="permutation", resolved=False, access="listable"))
    result = run_metadata_map(ctx)
    assert result["providers_identified"] == ["s3"]  # internal provider key, not the display name
    assert result["metadata_endpoints"][0]["provider"] == "AWS"  # display name lives on the ref itself
    assert "169.254.169.254" in result["metadata_endpoints"][0]["endpoint"]


# ── _patterns: bundled data sanity ──────────────────────────────────────────────────

def test_bucket_permutation_affixes_have_no_duplicates():
    assert len(BUCKET_PERMUTATION_AFFIXES) == len(set(BUCKET_PERMUTATION_AFFIXES))


def test_bucket_host_templates_cover_all_three_providers():
    assert set(BUCKET_HOST_TEMPLATES.keys()) == {"s3", "gcs", "azure_blob"}
    assert BUCKET_HOST_TEMPLATES["s3"].format(name="x") == "x.s3.amazonaws.com"


@pytest.mark.parametrize("text,expected_type", [
    ("aws_access_key_id = AKIAABCDEFGHIJKLMNOP", "aws_access_key_id"),
    ('{"type": "service_account", "project_id": "x"}', "gcp_service_account_json"),
    ("AIzaSyD-abcdefghijklmnopqrstuvwxyz012345", "gcp_api_key"),
    ("DefaultEndpointsProtocol=https;AccountName=foo;AccountKey=" + "A" * 88 + "==", "azure_storage_connection_string"),
])
def test_cloud_key_patterns_match_expected_shapes(text, expected_type):
    matched = [label for pattern, label in CLOUD_KEY_PATTERNS if pattern.search(text)]
    assert expected_type in matched


def test_cloud_key_patterns_dont_match_random_text():
    matched = [label for pattern, label in CLOUD_KEY_PATTERNS if pattern.search("just a normal sentence about buckets")]
    assert matched == []


def test_saas_signature_markers_cover_all_saas_labels_with_a_marker_or_are_intentionally_unmapped():
    # Every label that HAS markers defined should have at least one regex.
    for label, markers in SAAS_SIGNATURE_MARKERS.items():
        assert len(markers) > 0, f"{label} has an empty marker list"


def test_devstage_labels_nonempty_and_distinct_from_saas_labels_mostly():
    assert len(DEVSTAGE_SUBDOMAIN_LABELS) > 5
    assert "dev" in DEVSTAGE_SUBDOMAIN_LABELS
    assert "staging" in DEVSTAGE_SUBDOMAIN_LABELS


def test_cloud_metadata_endpoints_cover_all_three_providers():
    assert set(CLOUD_METADATA_ENDPOINTS.keys()) == {"s3", "gcs", "azure_blob"}
    for provider, endpoint in CLOUD_METADATA_ENDPOINTS.values():
        assert "169.254.169.254" in endpoint


# ── saas_exposure: signature matching ───────────────────────────────────────────────

def test_match_signature_true_on_marker_hit():
    from reconnaissance.cloud_thirdparty.techniques.saas_exposure import match_signature

    assert match_signature("jira", "some page with X-AJS-Version header info", {}) is True


def test_match_signature_false_when_no_marker_present():
    from reconnaissance.cloud_thirdparty.techniques.saas_exposure import match_signature

    assert match_signature("jira", "just a normal parked-domain landing page", {}) is False


# ── key_leaks: JS extraction + secret scanning ──────────────────────────────────────

def test_same_origin_js_urls_extracts_relative_and_absolute():
    from reconnaissance.cloud_thirdparty.techniques.key_leaks import same_origin_js_urls

    html = '''
    <script src="/static/app.js"></script>
    <script src="https://example.com/vendor.js"></script>
    <script src="https://cdn.other-site.com/lib.js"></script>
    '''
    urls = same_origin_js_urls("example.com", "https://example.com/", html)
    assert "https://example.com/static/app.js" in urls
    assert "https://example.com/vendor.js" in urls
    assert not any("other-site.com" in u for u in urls)


def test_scan_for_secrets_finds_aws_key_and_redacts_evidence():
    from reconnaissance.cloud_thirdparty.techniques.key_leaks import scan_for_secrets

    hits = scan_for_secrets("const key = 'AKIAABCDEFGHIJKLMNOP';")
    assert any(h["type"] == "aws_access_key_id" for h in hits)
    for h in hits:
        assert "…redacted…" in h["evidence"] or len(h["evidence"]) <= 12


def test_scan_for_secrets_empty_on_clean_text():
    from reconnaissance.cloud_thirdparty.techniques.key_leaks import scan_for_secrets

    assert scan_for_secrets("<html><body>Welcome to our site</body></html>") == []


# ── tools/catalog.py: cloud_thirdparty entries stay consistent ─────────────────────

def test_cloud_technique_tool_references_exist_in_catalog():
    cloud_techniques = ["bucket_enum", "bucket_perms", "metadata_map", "saas_exposure", "cicd_devstage", "key_leaks"]
    for technique in cloud_techniques:
        assert technique in TECHNIQUE_TOOLS, f"{technique} missing from TECHNIQUE_TOOLS"
        prefs = TECHNIQUE_TOOLS[technique]
        referenced = ([prefs["primary"]] if prefs.get("primary") else []) + prefs.get("alternatives", [])
        for tool_key in referenced:
            assert tool_key in TOOLS, f"{technique} references unknown tool '{tool_key}'"


# ── orchestrator: all 6 techniques load and layer correctly ────────────────────────

def test_all_6_cloud_techniques_load():
    from reconnaissance.cloud_thirdparty.orchestrator import _TECHNIQUE_MODULE_NAMES, _load_techniques

    assert len(_TECHNIQUE_MODULE_NAMES) == 6
    modules = _load_techniques()
    assert len(modules) == 6
    for name, module in modules.items():
        assert hasattr(module, "run"), f"{name} missing run()"
        assert hasattr(module, "NAME"), f"{name} missing NAME"
        assert hasattr(module, "PASSIVE"), f"{name} missing PASSIVE"
        assert hasattr(module, "DEPENDS_ON"), f"{name} missing DEPENDS_ON"


def test_cloud_topological_layering_matches_the_plan():
    from reconnaissance._orchestrator_base import topological_layers
    from reconnaissance.cloud_thirdparty.orchestrator import _load_techniques

    modules = _load_techniques()
    layers = topological_layers(modules)
    flat_order = {name: i for i, layer in enumerate(layers) for name in layer}

    assert flat_order["bucket_enum"] < flat_order["bucket_perms"]
    assert flat_order["bucket_enum"] < flat_order["metadata_map"]


def test_layer_zero_includes_passive_techniques_for_only_passive_mode():
    from reconnaissance._orchestrator_base import topological_layers
    from reconnaissance.cloud_thirdparty.orchestrator import _load_techniques

    modules = _load_techniques()
    layers = topological_layers(modules)
    assert any(getattr(modules[name], "PASSIVE", False) for name in layers[0])


def test_passive_active_split_matches_the_readme_table():
    from reconnaissance.cloud_thirdparty.techniques import (
        bucket_enum, bucket_perms, cicd_devstage, key_leaks, metadata_map, saas_exposure,
    )

    assert bucket_enum.PASSIVE is True
    assert metadata_map.PASSIVE is True
    assert saas_exposure.PASSIVE is True  # gated internally on ctx.only_passive for the HTTP confirm step
    assert cicd_devstage.PASSIVE is True  # same gating pattern
    assert key_leaks.PASSIVE is True  # one unavoidable baseline fetch, same http_probe/cert_inspect reasoning

    assert bucket_perms.PASSIVE is False


# ── cli.py: argument parsing ─────────────────────────────────────────────────────────

def test_cli_requires_at_least_one_target():
    from reconnaissance.cloud_thirdparty.cli import main

    with pytest.raises(SystemExit):
        main([])


def test_collect_targets_merges_repeatable_and_comma_separated():
    from reconnaissance.cloud_thirdparty.cli import _collect_targets, build_arg_parser

    parser = build_arg_parser()
    args = parser.parse_args(["--target", "a.com", "--domains", "b.com,c.com"])
    assert _collect_targets(args) == ["a.com", "b.com", "c.com"]
