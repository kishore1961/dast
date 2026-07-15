"""Unit tests for state/environment.py's Environment — the class that makes real
extracted attack surfaces (from attack_surface/orchestration.py) usable by the
agent loop, so its URL-resolution and merge logic is worth locking down."""
from state.environment import Environment, _extract_url


def test_extract_url_priority_order():
    # target_url beats url beats base_url beats action_full beats source_url
    surface = {
        "source_url": "http://example.com/source",
        "action_full": "http://example.com/action",
        "base_url": "http://example.com/base",
        "url": "http://example.com/url",
        "target_url": "http://example.com/target",
    }
    assert _extract_url(surface) == "http://example.com/target"


def test_extract_url_falls_back_through_keys():
    surface = {"source_url": "http://example.com/source"}
    assert _extract_url(surface) == "http://example.com/source"


def test_extract_url_empty_when_no_known_key():
    assert _extract_url({"random_key": "value"}) == ""


def test_environment_get_target_uses_real_forms_shape():
    # Matches attack_surface/extractors_original.py::extract_forms()'s output shape
    surface = {
        "source_url": "http://testfire.net/search.jsp",
        "action_full": "http://testfire.net/search.jsp",
        "method": "GET",
        "params": ["query"],
    }
    env = Environment(surface, "forms")
    assert env.get_target() == "http://testfire.net/search.jsp"
    assert env.initial.method == "GET"
    assert env.initial.params == ["query"]


def test_environment_get_target_cookies_surface_has_no_url():
    # attack_surface/_storage.py's "cookies" category has no url-like field at all —
    # scan/surfaces.py injects target_url when loading these for main_attack.py --auto.
    surface = {"name": "JSESSIONID", "sample_value": "abc123"}
    env = Environment(surface, "cookies")
    assert env.get_target() == ""


def test_apply_tool_output_merges_known_fields():
    env = Environment({"url": "http://example.com"}, "params")
    env.apply_tool_output({"detected_waf": "cloudflare", "technology_stack": ["nginx"]}, tool_name="xss_reflected")

    assert env.discovered.detected_waf == "cloudflare"
    assert "nginx" in env.discovered.technology_stack


def test_apply_tool_output_unknown_fields_go_to_custom():
    env = Environment({"url": "http://example.com"}, "params")
    env.apply_tool_output({"total_findings": 15, "critical_count": 0}, tool_name="csrf_endpoint_scan")

    assert env.discovered.custom["total_findings"] == 15
    assert env.discovered.custom["critical_count"] == 0


def test_apply_tool_output_ignores_empty_updates():
    env = Environment({"url": "http://example.com"}, "params")
    env.apply_tool_output({}, tool_name="noop")
    env.apply_tool_output(None, tool_name="noop")
    assert env.discovered.custom == {}


def test_to_tool_input_includes_custom_and_waf():
    env = Environment({"url": "http://example.com", "method": "GET"}, "params")
    env.apply_tool_output({"detected_waf": "cloudflare", "total_findings": 3}, tool_name="t")

    tool_input = env.to_tool_input()
    assert tool_input["url"] == "http://example.com"
    assert tool_input["detected_waf"] == "cloudflare"
    assert tool_input["total_findings"] == 3


def test_get_summary_shape():
    env = Environment({"url": "http://example.com", "method": "POST", "params": ["a"]}, "endpoint")
    summary = env.get_summary()
    assert summary["target"] == "http://example.com"
    assert summary["surface_type"] == "endpoint"
    assert summary["method"] == "POST"
