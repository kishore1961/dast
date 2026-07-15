"""Unit tests for tools/registry.py's ToolRegistry — pure logic, no MCP/network
dependency, previously had zero test coverage."""
from tools.registry import ToolRegistry


def test_register_and_get_manifest():
    registry = ToolRegistry()
    registry.register(name="sqli_boolean", server="sqli_boolean", description="Boolean-blind SQLi")

    manifest = registry.get_manifest("sqli_boolean")
    assert manifest is not None
    assert manifest.name == "sqli_boolean"
    assert manifest.server == "sqli_boolean"


def test_get_manifest_unknown_tool_returns_none():
    registry = ToolRegistry()
    assert registry.get_manifest("nonexistent") is None


def test_get_claude_tools_includes_reason_schema():
    registry = ToolRegistry()
    registry.register(name="xss_reflected", server="xss_reflected", description="Reflected XSS")

    tools = registry.get_claude_tools()
    assert len(tools) == 1
    assert tools[0]["name"] == "xss_reflected"
    assert "reason" in tools[0]["input_schema"]["properties"]
    assert tools[0]["input_schema"]["required"] == ["reason"]


def test_get_tool_names():
    registry = ToolRegistry()
    registry.register(name="a", server="s1", description="d1")
    registry.register(name="b", server="s2", description="d2")
    assert set(registry.get_tool_names()) == {"a", "b"}


def test_count():
    registry = ToolRegistry()
    assert registry.count() == 0
    registry.register(name="a", server="s1", description="d1")
    assert registry.count() == 1


def test_skill_id_mapping():
    registry = ToolRegistry()
    registry.register(
        name="sqli_boolean", server="sqli_boolean", description="d",
        tool_skills={"skill_id": "skill-1", "class": "injection"},
    )
    assert registry.get_skill_for_tool("sqli_boolean") == "skill-1"
    assert registry.get_registered_skill_ids() == {"skill-1"}


def test_skill_id_absent_when_not_provided():
    registry = ToolRegistry()
    registry.register(name="a", server="s1", description="d1")
    assert registry.get_skill_for_tool("a") is None
    assert registry.get_registered_skill_ids() == set()


def test_format_available_tools_excludes_used():
    registry = ToolRegistry()
    registry.register(name="a", server="s1", description="d1")
    registry.register(name="b", server="s2", description="d2")

    formatted = registry.format_available_tools(exclude={"a"})
    assert "a:" not in formatted
    assert "b:" in formatted


def test_format_available_tools_empty():
    registry = ToolRegistry()
    assert registry.format_available_tools() == "No tools available."
