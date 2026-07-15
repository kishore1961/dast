"""Import smoke test for every server/*/*_server.py MCP tool-server wrapper.

Would have caught, automatically and without a live testfire.net run, the 3
function/module-name-mismatch bugs found this session (sqli_boolean_server.py,
xss_reflected_server.py, csrf_get_param_server.py each imported a name that didn't
exist in the real pentesting_tools/* module). Importing these modules is safe —
each only starts its MCP stdio server loop under `if __name__ == "__main__":`, so
importing just defines the @mcp.tool() function without blocking on stdio.
"""
import importlib
from pathlib import Path

import pytest

SERVER_ROOT = Path(__file__).resolve().parent.parent / "server"

_ALL_SERVER_MODULES = sorted(
    ".".join(p.relative_to(SERVER_ROOT.parent).with_suffix("").parts)
    for p in SERVER_ROOT.glob("*/*_server.py")
)

# cookie_Security_server.py imports pentesting_tools.cookie.cookie_security_flag,
# which does not exist anywhere in this repo (no pentesting_tools/cookie/ package at
# all) — a missing implementation, not a naming bug like the 3 that were fixed.
# Writing that scanner is new attack-scanning logic, out of scope to fix here — see
# server/README.md. Documented as an expected failure rather than silently skipped,
# so this test still fails loudly if anything else in the module breaks.
_KNOWN_BROKEN = {"server.cookies.cookie_Security_server"}


@pytest.mark.parametrize("module_name", _ALL_SERVER_MODULES)
def test_server_module_imports(module_name):
    if module_name in _KNOWN_BROKEN:
        with pytest.raises(ModuleNotFoundError, match="pentesting_tools.cookie"):
            importlib.import_module(module_name)
        pytest.xfail(f"{module_name}: pentesting_tools/cookie/ does not exist (see server/README.md)")
        return

    module = importlib.import_module(module_name)
    assert hasattr(module, "mcp"), f"{module_name} should define an `mcp` FastMCP instance"
