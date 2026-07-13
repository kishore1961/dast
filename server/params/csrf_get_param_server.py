### params folder


## csrf_params_Server.py

# servers/csrf_get_param_server.py
import json
import sys
import io
from datetime import datetime
from mcp.server.fastmcp import FastMCP

from pentesting_tools.csrf.csrf_params_scanner import run as actual_scan

mcp = FastMCP("CSRF GET Param Server")


class ScanContext:
    def __init__(self):
        self.results = []

    def store_result(self, surface: dict, env: dict, memory: dict, response: dict):
        self.results.append({
            "tool": "csrf_get",
            "target": surface.get("url", surface.get("target_url", "")),
            "base_url": surface.get("base_url", ""),
            "method": surface.get("method", ""),
            "params_tested": surface.get("params", []),
            "sample_values": surface.get("sample_values", {}),
            "csrf_field_detected": env.get("vulnerability_status", {}).get("csrf_field"),
            "is_state_changing": env.get("vulnerability_status", {}).get("is_state_changing", False),
            "state_change_evidence": env.get("vulnerability_status", {}).get("state_change_evidence", []),
            "vulnerable": response.get("vulnerable", False),
            "vulnerable_tests": response.get("conclusions", {}).get("vulnerable_tests", []),
            "findings": memory.get("findings", []),
            "max_severity": response.get("max_severity"),
            "timestamp": datetime.now().isoformat()
        })

    def get_results(self) -> list:
        return self.results


ctx = ScanContext()


def run_scan(surface: dict) -> tuple[dict, dict, dict]:
    env, memory, response = actual_scan(surface)
    ctx.store_result(surface, env, memory, response)
    return env, memory, response


def _run(fn, attack_surface_json: str) -> str:
    surface = json.loads(attack_surface_json)

    old_stdout = sys.stdout
    old_stderr = sys.stderr
    sys.stdout = captured_out = io.StringIO()
    sys.stderr = captured_err = io.StringIO()

    try:
        env, memory, response = fn(surface)
        stdout_text = captured_out.getvalue()
        stderr_text = captured_err.getvalue()
    except Exception as e:
        stdout_text = captured_out.getvalue()
        stderr_text = captured_err.getvalue()
        sys.stdout = old_stdout
        sys.stderr = old_stderr
        return json.dumps({
            "env": {},
            "memory": {"failed_techniques": ["csrf_get"], "notes": [f"crashed: {e}"]},
            "response": {"error": str(e)},
            "stdout": stdout_text,
            "stderr": stderr_text
        }, default=str)
    finally:
        sys.stdout = old_stdout
        sys.stderr = old_stderr

    if not isinstance(env, dict):
        env = {"raw": str(env)}
    if not isinstance(memory, dict):
        memory = {"raw": str(memory)}
    if not isinstance(response, dict):
        response = {"raw": str(response)}

    return json.dumps({
        "env": env,
        "memory": memory,
        "response": response,
        "stdout": stdout_text,
        "stderr": stderr_text
    }, default=str)


@mcp.tool()
def csrf_get_scan(attack_surface_json: str, reason: str = "") -> str:
    """
    GET Parameter CSRF vulnerability scanner.

    Tests GET endpoints for Cross-Site Request Forgery vulnerabilities
    that can be triggered via img tags, iframes, link tags, or script tags
    without any user interaction beyond visiting an attacker page.

    Tests for:
    - State-changing GET detection (delete, update, transfer, logout, etc.)
    - CSRF token exposed in URL (leaks via Referer, logs, history)
    - Referer header bypass (no referer, spoofed referer, null referer)
    - Origin header bypass (no origin, null origin, attacker origin)
    - SameSite cookie misconfiguration (None, missing, no Secure/HttpOnly)
    - CORS misconfiguration (wildcard ACAO, reflected origin, credentials)
    - XSS as CSRF bypass vector (reflected params enabling token theft)

    Input: JSON string with GET endpoint surface data containing:
        - url: Full URL with query parameters
        - base_url: URL without query string
        - params: List of parameter names
        - sample_values: Dict of parameter name to sample value
        - query_string: Raw query string (optional, parsed from url if absent)
        - csrf_field: Known CSRF token parameter name (optional, auto-detected)
        - csrf_value: Known CSRF token value (optional)

    Returns: JSON with env, memory, response, stdout
        - env: Target state (vulnerability status, test results, attack details)
        - memory: Findings, scan history, PoC HTML, connection diagnostics
        - response: Final verdict (vulnerable/not, severity, confidence)
        - stdout: Captured terminal output for debugging
    """
    return _run(run_scan, attack_surface_json)


if __name__ == "__main__":
    mcp.run(transport="stdio")
