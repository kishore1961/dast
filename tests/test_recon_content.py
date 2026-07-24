"""Unit tests for reconnaissance/content_discovery/. Pure logic only — no network calls,
no external tool invocations. See reconnaissance/content_discovery/README.md for what
this module does."""
from unittest.mock import MagicMock, patch

import pytest

from reconnaissance.content_discovery._patterns import (
    BUCKET_HOST_TEMPLATES, BUCKET_PERMUTATION_AFFIXES, BUCKET_REF_PATTERNS, DOC_EXTENSIONS,
    DORK_TEMPLATES, EXPOSED_VCS_PATHS, VCS_CONTENT_VALIDATORS,
)
from reconnaissance.content_discovery.models import (
    BucketRef, ContentProfile, ContentReconResult, DiscoveredURL, DocMetadata, VcsExposure,
)
from reconnaissance.models import Finding, Leak
from reconnaissance.tools.catalog import TECHNIQUE_TOOLS, TOOLS


# ── models: dataclass -> dict cleaning and aggregate views ──────────────────────────

def test_discovered_url_to_dict_omits_empty_fields():
    u = DiscoveredURL(url="https://example.com/a", source="wayback")
    d = u.to_dict()
    assert d["url"] == "https://example.com/a"
    assert "status" not in d
    assert "content_type" not in d


def test_content_profile_to_dict_nests_children():
    profile = ContentProfile(domain="example.com")
    profile.urls.append(DiscoveredURL(url="https://example.com/x", source="wayback"))
    profile.leaks.append(Leak(type="aws_access_key_id", source="target_js", ref="https://example.com/app.js"))
    profile.findings.append(Finding(technique="exposed_vcs", title="Exposed git"))
    d = profile.to_dict()
    assert d["urls"][0]["url"] == "https://example.com/x"
    assert d["leaks"][0]["type"] == "aws_access_key_id"
    assert d["findings"][0]["title"] == "Exposed git"


def test_content_recon_result_aggregate_views():
    profile = ContentProfile(domain="example.com")
    profile.urls.append(DiscoveredURL(url="https://example.com/a", source="wayback"))
    profile.leaks.append(Leak(type="password", source="pastebin", ref="https://pastebin.com/x"))
    result = ContentReconResult(target="example.com", domain="content_discovery", run_id="r1",
                                 generated_at="now", profile=profile, request_count=12)
    assert result.all_urls == ["https://example.com/a"]
    assert len(result.all_leaks) == 1
    assert result.to_dict()["request_count"] == 12


def test_leak_reused_from_shared_models_not_redefined():
    from reconnaissance.content_discovery.models import Leak as ContentLeak
    assert ContentLeak is Leak


# ── context: ContentReconContext URL dedup + accumulators ──────────────────────────

def test_add_url_dedups_by_normalized_url():
    from reconnaissance.content_discovery.context import ContentReconContext

    ctx = ContentReconContext("example.com")
    ctx.add_url("https://example.com/a/", source="wayback")
    ctx.add_url("https://example.com/a", source="search_dorking")  # same after normalize
    assert ctx.get_urls() == ["https://example.com/a/"]


def test_add_url_updates_status_on_existing_entry():
    from reconnaissance.content_discovery.context import ContentReconContext

    ctx = ContentReconContext("example.com")
    ctx.add_url("https://example.com/a", source="wayback")
    ctx.add_url("https://example.com/a", source="wayback", status=200, content_type="text/html")
    assert ctx.profile.urls[0].status == 200
    assert ctx.profile.urls[0].content_type == "text/html"


def test_domain_extraction_from_full_url_target():
    from reconnaissance.content_discovery.context import ContentReconContext

    ctx = ContentReconContext("https://sub.example.com/path?q=1")
    assert ctx.domain == "sub.example.com"


# ── search_dorking: dork query building + DDG result extraction ────────────────────

def test_build_dork_queries_substitutes_domain():
    from reconnaissance.content_discovery.techniques.search_dorking import _build_dork_queries

    queries = _build_dork_queries("example.com")
    assert len(queries) == len(DORK_TEMPLATES)
    assert "site:example.com" in queries
    assert any("filetype:pdf" in q for q in queries)


def test_extract_ddg_result_url_unwraps_redirect():
    from reconnaissance.content_discovery.techniques.search_dorking import _extract_ddg_result_url

    href = "//duckduckgo.com/l/?uddg=https%3A%2F%2Fexample.com%2Fpage&rut=abc123"
    assert _extract_ddg_result_url(href) == "https://example.com/page"


def test_extract_ddg_result_url_passes_through_absolute_url():
    from reconnaissance.content_discovery.techniques.search_dorking import _extract_ddg_result_url

    assert _extract_ddg_result_url("https://example.com/direct") == "https://example.com/direct"


def test_extract_ddg_result_url_none_for_relative_non_redirect():
    from reconnaissance.content_discovery.techniques.search_dorking import _extract_ddg_result_url

    assert _extract_ddg_result_url("/relative/path") is None


# ── wayback: CDX response parsing ───────────────────────────────────────────────────

def test_via_cdx_skips_header_row():
    from reconnaissance.content_discovery.context import ContentReconContext
    from reconnaissance.content_discovery.techniques.wayback import _via_cdx

    ctx = ContentReconContext("example.com")
    fake_resp = MagicMock(status_code=200)
    fake_resp.json.return_value = [["original"], ["https://example.com/a"], ["https://example.com/b"]]
    with patch.object(ctx, "get", return_value=fake_resp):
        urls = _via_cdx(ctx, "example.com")
    assert urls == ["https://example.com/a", "https://example.com/b"]


def test_via_cdx_returns_empty_on_non_200():
    from reconnaissance.content_discovery.context import ContentReconContext
    from reconnaissance.content_discovery.techniques.wayback import _via_cdx

    ctx = ContentReconContext("example.com")
    fake_resp = MagicMock(status_code=503)
    with patch.object(ctx, "get", return_value=fake_resp):
        assert _via_cdx(ctx, "example.com") == []


def test_via_cdx_returns_empty_on_malformed_json():
    from reconnaissance.content_discovery.context import ContentReconContext
    from reconnaissance.content_discovery.techniques.wayback import _via_cdx

    ctx = ContentReconContext("example.com")
    fake_resp = MagicMock(status_code=200)
    fake_resp.json.side_effect = ValueError("bad json")
    with patch.object(ctx, "get", return_value=fake_resp):
        assert _via_cdx(ctx, "example.com") == []


# ── doc_metadata: PDF/OOXML/EXIF parsers (synthetic data, no network) ──────────────

def test_parse_pdf_info_extracts_author_and_producer():
    from reconnaissance.content_discovery.techniques.doc_metadata import _parse_pdf_info

    pdf_bytes = b"%PDF-1.4\n<< /Author (Jane Doe) /Producer (Adobe Acrobat 21.0) /CreationDate (D:20230115120000) >>\n%%EOF"
    meta = _parse_pdf_info("http://example.com/doc.pdf", pdf_bytes)
    assert meta.author == "Jane Doe"
    assert meta.software == "Adobe Acrobat 21.0"
    assert meta.created == "D:20230115120000"


def test_parse_pdf_info_returns_none_when_no_fields_found():
    from reconnaissance.content_discovery.techniques.doc_metadata import _parse_pdf_info

    assert _parse_pdf_info("http://example.com/doc.pdf", b"%PDF-1.4\nno metadata here\n%%EOF") is None


def test_parse_ooxml_core_extracts_creator_and_application():
    import io
    import zipfile

    from reconnaissance.content_discovery.techniques.doc_metadata import _parse_ooxml_core

    core_xml = b'''<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/">
<dc:creator>John Smith</dc:creator>
<dcterms:created>2023-01-15T10:00:00Z</dcterms:created>
</cp:coreProperties>'''
    app_xml = b'''<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties">
<Application>Microsoft Office Word</Application>
</Properties>'''
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("docProps/core.xml", core_xml)
        zf.writestr("docProps/app.xml", app_xml)

    meta = _parse_ooxml_core("http://example.com/doc.docx", buf.getvalue())
    assert meta.author == "John Smith"
    assert meta.software == "Microsoft Office Word"
    assert meta.created == "2023-01-15T10:00:00Z"


def test_parse_ooxml_core_returns_none_for_non_zip_data():
    from reconnaissance.content_discovery.techniques.doc_metadata import _parse_ooxml_core

    assert _parse_ooxml_core("http://example.com/doc.docx", b"not a zip file") is None


def test_candidate_doc_urls_filters_by_extension():
    from reconnaissance.content_discovery.context import ContentReconContext
    from reconnaissance.content_discovery.techniques.doc_metadata import _candidate_doc_urls

    ctx = ContentReconContext("example.com")
    ctx.add_url("https://example.com/report.pdf")
    ctx.add_url("https://example.com/page.html")
    ctx.add_url("https://example.com/sheet.xlsx?download=1")
    urls = _candidate_doc_urls(ctx)
    assert "https://example.com/report.pdf" in urls
    assert "https://example.com/sheet.xlsx?download=1" in urls
    assert "https://example.com/page.html" not in urls


# ── bucket_discovery: reference extraction, permutation, scope-gated access check ──

def test_extract_refs_matches_s3_and_gcs_patterns():
    from reconnaissance.content_discovery.techniques.bucket_discovery import _extract_refs

    text = "see https://my-assets.s3.amazonaws.com/file and https://data-lake.storage.googleapis.com/x"
    refs = _extract_refs(text)
    providers = {r.provider for r in refs}
    names = {r.name for r in refs}
    assert "s3" in providers and "gcs" in providers
    assert "my-assets" in names and "data-lake" in names


def test_permute_names_includes_bare_label_and_affixed_variants():
    from reconnaissance.content_discovery.techniques.bucket_discovery import _permute_names

    names = _permute_names("example")
    assert "example" in names
    assert "example-backup" in names
    assert "backup-example" in names
    assert len(names) == len(set(names))  # no duplicates


def test_check_public_access_returns_none_when_out_of_scope():
    from reconnaissance.content_discovery.context import ContentReconContext
    from reconnaissance.content_discovery.techniques.bucket_discovery import _check_public_access
    from reconnaissance.content_discovery.models import BucketRef as BR

    ctx = ContentReconContext("example.com")
    bucket = BR(name="example-backup", provider="s3", url="https://example-backup.s3.amazonaws.com/")
    with patch.object(ctx, "get") as mock_get:
        result = _check_public_access(ctx, bucket)
    assert result is None  # scope-blocked, never even attempted a request
    mock_get.assert_not_called()


def test_check_public_access_classifies_listable():
    from reconnaissance.content_discovery.context import ContentReconContext
    from reconnaissance.content_discovery.techniques.bucket_discovery import _check_public_access
    from reconnaissance.content_discovery.models import BucketRef as BR

    ctx = ContentReconContext("example.com", extra_scope_allow=["example-backup.s3.amazonaws.com"])
    bucket = BR(name="example-backup", provider="s3", url="https://example-backup.s3.amazonaws.com/")
    fake_resp = MagicMock(status_code=200, text="<ListBucketResult>...</ListBucketResult>")
    with patch.object(ctx, "get", return_value=fake_resp):
        assert _check_public_access(ctx, bucket) == "listable"


# ── code_dorking / paste_monitor: secret scanning + redaction ──────────────────────

def test_scan_snippet_for_secrets_finds_and_redacts():
    from reconnaissance.content_discovery.techniques.code_dorking import scan_snippet_for_secrets

    # A well-formed AWS secret access key (40 base64 chars) — the value must actually match
    # the canonical SECRET_PATTERNS this scanner reuses; an AKIA... value here would be an
    # access-key *ID*, not a secret, and wouldn't (correctly) match the aws_secret pattern.
    hits = scan_snippet_for_secrets("aws_secret_access_key = 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY'")
    assert len(hits) >= 1
    for h in hits:
        assert len(h["evidence"]) < 50  # redacted, not the full match dumped verbatim


def test_scan_snippet_for_secrets_empty_on_clean_text():
    from reconnaissance.content_discovery.techniques.code_dorking import scan_snippet_for_secrets

    assert scan_snippet_for_secrets("just a normal code comment") == []


def test_code_dorking_skips_gracefully_without_token(monkeypatch):
    from reconnaissance.content_discovery.context import ContentReconContext
    from reconnaissance.content_discovery.techniques.code_dorking import run as run_code_dorking

    ctx = ContentReconContext("example.com")
    with patch.object(ctx.registry, "choose", return_value=None):
        result = run_code_dorking(ctx)
    assert result["found"] is False
    assert "skipped" in result


def test_to_raw_url_converts_pastebin_page_url():
    from reconnaissance.content_discovery.techniques.paste_monitor import _to_raw_url

    assert _to_raw_url("https://pastebin.com/AbCd1234") == "https://pastebin.com/raw/AbCd1234"
    assert _to_raw_url("https://pastebin.com/raw/AbCd1234") == "https://pastebin.com/raw/AbCd1234"


def test_paste_monitor_reliable_false_when_search_blocked():
    from reconnaissance.content_discovery.context import ContentReconContext
    from reconnaissance.content_discovery.techniques.paste_monitor import _best_effort_paste_search

    ctx = ContentReconContext("example.com")
    fake_resp = MagicMock(status_code=429)
    with patch.object(ctx, "get", return_value=fake_resp):
        urls, reliable = _best_effort_paste_search(ctx, "example.com")
    assert urls == []
    assert reliable is False


# ── exposed_vcs: content validation (soft-404 rejection) ───────────────────────────

def test_validate_git_head_accepts_real_ref():
    from reconnaissance.content_discovery.techniques.exposed_vcs import _validate

    assert _validate("git", "ref: refs/heads/main\n") is True


def test_validate_git_head_rejects_html_soft_404():
    from reconnaissance.content_discovery.techniques.exposed_vcs import _validate

    assert _validate("git", "<html><body>404 Not Found</body></html>") is False


def test_validate_env_accepts_key_value_lines():
    from reconnaissance.content_discovery.techniques.exposed_vcs import _validate

    assert _validate("env", "DATABASE_URL=postgres://user:pass@host/db\nSECRET_KEY=abc123") is True


def test_probe_path_respects_scope_guard():
    from reconnaissance.content_discovery.context import ContentReconContext
    from reconnaissance.content_discovery.techniques.exposed_vcs import _probe_path

    ctx = ContentReconContext("example.com")
    with patch.object(ctx, "get") as mock_get:
        result = _probe_path(ctx, "https://unrelated-other-site.com", "/.git/HEAD", "git")
    assert result is None
    mock_get.assert_not_called()


def test_exposed_vcs_paths_cover_git_and_env():
    kinds = {kind for _, kind in EXPOSED_VCS_PATHS}
    assert "git" in kinds
    assert "env" in kinds


# ── _patterns: bundled data sanity ──────────────────────────────────────────────────

def test_dork_templates_all_contain_domain_placeholder():
    for t in DORK_TEMPLATES:
        assert "{domain}" in t


def test_bucket_permutation_affixes_no_duplicates():
    assert len(BUCKET_PERMUTATION_AFFIXES) == len(set(BUCKET_PERMUTATION_AFFIXES))


def test_bucket_host_templates_cover_three_providers():
    assert set(BUCKET_HOST_TEMPLATES.keys()) == {"s3", "gcs", "azure_blob"}


def test_doc_extensions_include_pdf_and_office_and_images():
    assert ".pdf" in DOC_EXTENSIONS
    assert ".docx" in DOC_EXTENSIONS
    assert ".jpg" in DOC_EXTENSIONS


# ── tools/catalog.py: content_discovery entries stay consistent ────────────────────

def test_content_technique_tool_references_exist_in_catalog():
    content_techniques = [
        "search_dorking", "code_dorking", "paste_monitor", "wayback",
        "doc_metadata", "bucket_discovery", "exposed_vcs",
    ]
    for technique in content_techniques:
        assert technique in TECHNIQUE_TOOLS, f"{technique} missing from TECHNIQUE_TOOLS"
        prefs = TECHNIQUE_TOOLS[technique]
        referenced = ([prefs["primary"]] if prefs.get("primary") else []) + prefs.get("alternatives", [])
        for tool_key in referenced:
            assert tool_key in TOOLS, f"{technique} references unknown tool '{tool_key}'"


def test_github_api_tool_declares_env_keys():
    assert TOOLS["github_api"]["type"] == "api"
    assert "RECON_GITHUB_TOKEN" in TOOLS["github_api"]["env_keys"]


# ── orchestrator: all 7 techniques load and layer correctly ────────────────────────

def test_all_7_content_techniques_load():
    from reconnaissance.content_discovery.orchestrator import _TECHNIQUE_MODULE_NAMES, _load_techniques

    assert len(_TECHNIQUE_MODULE_NAMES) == 7
    modules = _load_techniques()
    assert len(modules) == 7
    for name, module in modules.items():
        assert hasattr(module, "run"), f"{name} missing run()"
        assert hasattr(module, "NAME"), f"{name} missing NAME"
        assert hasattr(module, "PASSIVE"), f"{name} missing PASSIVE"
        assert hasattr(module, "DEPENDS_ON"), f"{name} missing DEPENDS_ON"


def test_content_topological_layering_matches_the_plan():
    from reconnaissance._orchestrator_base import topological_layers
    from reconnaissance.content_discovery.orchestrator import _load_techniques

    modules = _load_techniques()
    layers = topological_layers(modules)
    flat_order = {name: i for i, layer in enumerate(layers) for name in layer}

    assert flat_order["wayback"] < flat_order["doc_metadata"]
    assert flat_order["search_dorking"] < flat_order["doc_metadata"]
    assert flat_order["wayback"] < flat_order["bucket_discovery"]
    assert flat_order["search_dorking"] < flat_order["bucket_discovery"]


def test_layer_zero_includes_passive_techniques_for_only_passive_mode():
    from reconnaissance._orchestrator_base import topological_layers
    from reconnaissance.content_discovery.orchestrator import _load_techniques

    modules = _load_techniques()
    layers = topological_layers(modules)
    assert any(getattr(modules[name], "PASSIVE", False) for name in layers[0])


def test_passive_active_split_matches_the_readme_table():
    from reconnaissance.content_discovery.techniques import (
        bucket_discovery, code_dorking, doc_metadata, exposed_vcs, paste_monitor,
        search_dorking, wayback,
    )

    assert search_dorking.PASSIVE is True
    assert code_dorking.PASSIVE is True
    assert paste_monitor.PASSIVE is True
    assert wayback.PASSIVE is True
    assert bucket_discovery.PASSIVE is True  # gated internally on ctx.only_passive for the access check

    assert doc_metadata.PASSIVE is False
    assert exposed_vcs.PASSIVE is False


# ── cli.py: argument parsing ─────────────────────────────────────────────────────────

def test_cli_requires_at_least_one_target():
    from reconnaissance.content_discovery.cli import main

    with pytest.raises(SystemExit):
        main([])


def test_collect_targets_merges_repeatable_and_comma_separated():
    from reconnaissance.content_discovery.cli import _collect_targets, build_arg_parser

    parser = build_arg_parser()
    args = parser.parse_args(["--target", "a.com", "--domains", "b.com,c.com"])
    assert _collect_targets(args) == ["a.com", "b.com", "c.com"]
