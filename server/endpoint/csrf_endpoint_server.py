
# servers/csrf_endpoint_server.py
import json
import sys
import io
from datetime import datetime
from mcp.server.fastmcp import FastMCP

from pentesting_tools.csrf.csrf_endpoints_scanner import run_csrf_scan as actual_scan

mcp = FastMCP("CSRF Endpoint Server")


class ScanContext:
    def __init__(self):
        self.results = []

    def store_result(self, surface: dict, env: dict, memory: dict, response: dict):
        self.results.append({
            "tool": "csrf_endpoint",
            "target": surface.get("url", surface.get("base_url", "")),
            "method": surface.get("method", ""),
            "request_content_type": surface.get("request_content_type", ""),
            "params_tested": surface.get("params", []),
            "csrf_field_detected": env.get("csrf_protection", {}).get("csrf_field_name"),
            "body_type": env.get("body_type", ""),
            "vulnerable": response.get("vulnerable", False),
            "vulnerable_tests": response.get("conclusions", {}).get("tests_performed", []),
            "severity_counts": response.get("conclusions", {}).get("severity_counts", {}),
            "findings": memory.get("all_findings", []),
            "max_severity": (
                "CRITICAL" if response.get("conclusions", {}).get("severity_counts", {}).get("CRITICAL", 0) > 0
                else "HIGH" if response.get("conclusions", {}).get("severity_counts", {}).get("HIGH", 0) > 0
                else "MEDIUM" if response.get("conclusions", {}).get("severity_counts", {}).get("MEDIUM", 0) > 0
                else "LOW" if response.get("conclusions", {}).get("severity_counts", {}).get("LOW", 0) > 0
                else None
            ),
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
            "memory": {"failed_techniques": ["csrf_endpoint"], "notes": [f"crashed: {e}"]},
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
def csrf_endpoint_scan(attack_surface_json: str, reason: str = "") -> str:
    """
    Universal Endpoint CSRF vulnerability scanner.

    Tests ANY HTTP endpoint (POST, PUT, DELETE, PATCH) for Cross-Site Request
    Forgery vulnerabilities. Handles all body formats: form-urlencoded, JSON,
    XML, and multipart.

    Tests for:
    - Missing CSRF token (submit without token entirely)
    - Empty/null token acceptance (empty string, "null", "0", "undefined", etc.)
    - Token reuse across multiple requests (single-use validation)
    - Token manipulation (reversed, truncated, mutated, random same-length)
    - HTTP method override bypass (GET/PUT/PATCH/DELETE + X-HTTP-Method-Override headers)
    - Content-Type bypass (text/plain, form-urlencoded, multipart — no CORS preflight)
    - CORS misconfiguration (wildcard ACAO, reflected origin, credentials+reflected)

    Automatically detects:
    - Body format (JSON, form-urlencoded, XML, multipart) from Content-Type
    - CSRF token field by matching parameter names against known patterns
    - Constructs appropriate request body for each format during testing

    Input: JSON string with endpoint surface data containing:
        - url: Target endpoint URL
        - method: HTTP method (POST, PUT, DELETE, PATCH)
        - request_content_type: Content-Type of the request body
        - response_content_type: Expected Content-Type of the response (optional)
        - request_body_sample: Raw request body string (form-encoded, JSON, or XML)
        - params: List of parameter names
        - extra_headers: Additional headers to include (optional)
        - file_fields: File upload field definitions (optional, for multipart)

    Returns: JSON with env, memory, response, stdout
        - env: Target state (vulnerability status, CSRF protection, severity breakdown)
        - memory: All findings grouped by test, scan history, CSRF knowledge
        - response: Final verdict (vulnerable/not, severity counts, confidence)
        - stdout: Captured terminal output for debugging
    """
    return _run(run_scan, attack_surface_json)


if __name__ == "__main__":
    mcp.run(transport="stdio")
