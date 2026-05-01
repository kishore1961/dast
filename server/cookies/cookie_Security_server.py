### servers folder

## cookies folder

## cookie_security_server.py

# servers/cookie_security_server.py
import json
import sys
import io
from datetime import datetime
from mcp.server.fastmcp import FastMCP

from pentesting_tools.cookie.cookie_security_flag import run_cookie_security_scan as actual_scan

mcp = FastMCP("Cookie Security Server")


class ScanContext:
    def __init__(self):
        self.results = []

    def store_result(self, surface: dict, env: dict, memory: dict, response: dict):
        self.results.append({
            "tool": "cookie_security",
            "target": surface.get("target_url", ""),
            "surface_type": surface.get("surface_type", "cookies"),
            "cookie_count": surface.get("count", len(surface.get("data", []))),
            "vulnerable_cookies": env.get("cookie_counts", {}).get("vulnerable", 0),
            "missing_flags": env.get("missing_flags", {}),
            "waf_detected": surface.get("waf_detected", False),
            "waf_type": surface.get("waf_type", "none"),
            "live_verified": env.get("verification_status", {}).get("live_verified", False),
            "discrepancies": env.get("verification_status", {}).get("discrepancies", 0),
            "vulnerable": response.get("vulnerable", False),
            "severity_counts": response.get("conclusions", {}).get("severity_counts", {}),
            "findings": memory.get("all_issues", []),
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

    # Normalize: if flat cookie dict (has "name" but no "data"), wrap it
    if "name" in surface and "data" not in surface:
        target_url = surface.pop("target_url", "")
        surface_type = surface.pop("surface_type", "cookies")
        cookie_obj = surface
        surface = {
            "target_url": target_url,
            "surface_type": surface_type,
            "data": [cookie_obj],
        }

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
            "memory": {"failed_techniques": ["cookie_security"], "notes": [f"crashed: {e}"]},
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
def cookie_security_scan(attack_surface_json: str, reason: str = "") -> str:
    """
    Cookie Security Flag scanner.

    Analyzes cookies for missing or misconfigured security flags that
    expose the application to XSS-based cookie theft, MITM interception,
    and CSRF attacks. Optionally live-verifies flags against the actual
    server using curl.

    Checks for:
    - Missing HttpOnly flag (CWE-1004: cookie accessible via JavaScript)
    - Missing Secure flag (CWE-614: cookie sent over unencrypted HTTP)
    - Missing SameSite flag (CWE-1275: cookie sent with cross-site requests)
    - SameSite=None without Secure flag (browsers reject or ignore the cookie)
    - SameSite=None explicitly set (cookie sent on all cross-origin requests)
    - Sensitive cookies with ALL flags missing (session/auth cookies with zero protection)

    Automatically detects sensitive cookies by name pattern matching:
    - Session IDs: JSESSIONID, PHPSESSID, ASP.NET_SessionId, connect.sid
    - Auth tokens: jwt, access_token, refresh_token, auth, login
    - Framework cookies: laravel_session, wordpress_logged_in, wp_*
    - CSRF tokens: csrf, xsrf (flags still matter for token cookies)

    Severity escalation: findings on sensitive cookies are automatically
    elevated (e.g. missing HttpOnly on JSESSIONID → CRITICAL instead of HIGH).

    Live verification (when curl is available):
    - Fetches actual Set-Cookie headers from the server
    - Compares input data against live server response
    - Reports discrepancies between expected and actual flags

    Input: JSON string with cookie surface data containing:
        - target_url: URL where cookies were observed
        - surface_type: "cookies" (default)
        - description: Human-readable description (optional)
        - count: Number of cookies (optional, derived from data length)
        - waf_detected: Whether a WAF was detected (optional)
        - waf_type: WAF identifier string (optional)
        - bypass_mode: WAF bypass mode used (optional)
        - extracted_at: Timestamp when cookies were captured (optional)
        - data: List of cookie objects, each containing:
            - name: Cookie name (e.g. "JSESSIONID")
            - sample_value: Cookie value
            - httponly: Boolean — whether HttpOnly flag is set
            - secure: Boolean — whether Secure flag is set
            - samesite: String — "Strict", "Lax", "None", or "not set"
            - path: Cookie path (e.g. "/")
            - domain: Cookie domain (e.g. ".example.com")

    Returns: JSON with env, memory, response, stdout
        - env: Target state (cookie counts, missing flags, verification status, WAF info)
        - memory: All cookie details, all issues, severity database, verification details
        - response: Final verdict (vulnerable/not, severity counts, missing flag breakdown)
        - stdout: Captured terminal output for debugging
    """
    return _run(run_scan, attack_surface_json)


if __name__ == "__main__":
    mcp.run(transport="stdio")