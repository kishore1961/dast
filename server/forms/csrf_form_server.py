### forms

## csrf_form_server.py

# servers/csrf_form_server.py
import json
import sys
import io
from datetime import datetime
from mcp.server.fastmcp import FastMCP

from pentesting_tools.csrf.csrf_form_scanner import run_csrf_scan as actual_scan

mcp = FastMCP("CSRF FORM Server")


class ScanContext:
    def __init__(self):
        self.results = []

    def store_result(self, surface: dict, env: dict, memory: dict, response: dict):
        self.results.append({
            "tool": "csrf",
            "target": surface.get("action_full", surface.get("source_url", "")),
            "method": surface.get("method", ""),
            "form_id": surface.get("form_id", ""),
            "form_name": surface.get("form_name", ""),
            "params_tested": surface.get("params", []),
            "csrf_field_detected": env.get("vulnerability_status", {}).get("csrf_field"),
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
            "memory": {"failed_techniques": ["csrf"], "notes": [f"crashed: {e}"]},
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
def csrf_scan(attack_surface_json: str, reason: str = "") -> str:
    """
    Cross-Site Request Forgery (CSRF) vulnerability scanner.

    Tests for:
    - Missing CSRF token
    - Empty/null token acceptance
    - Token reuse across requests
    - Token manipulation (weak validation)
    - Cross-session token acceptance
    - HTTP method override bypass
    - Content-Type bypass
    - Referer header bypass
    - Origin header bypass

    Also analyzes security headers and cookie flags.

    Input: JSON string with form surface data containing:
        - source_url: Page containing the form
        - action_full: Form submission URL
        - method: HTTP method (POST/GET)
        - params: List of parameter names
        - param_details: Parameter type info
        - original_values: Default parameter values
        - form_id, form_name: Form identifiers

    Returns: JSON with env, memory, response, stdout
    """
    return _run(run_scan, attack_surface_json)


if __name__ == "__main__":
    mcp.run(transport="stdio")

