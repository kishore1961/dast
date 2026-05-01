
## sqli_error_server.py

# servers/sqli_error_server.py
import json
import sys
import io
from datetime import datetime
from mcp.server.fastmcp import FastMCP


from pentesting_tools.sqli.sqli_error import run_error_scan as actual_scan

mcp = FastMCP("SQLi Error Server")


class ScanContext:
    def __init__(self):
        self.results = []

    def store_result(self, surface: dict, env: dict, memory: dict, response: dict):
        self.results.append({
            "tool": "sqli_error",
            "target": surface.get("action", ""),
            "method": surface.get("method", ""),
            "params_tested": surface.get("params", []),
            "findings": memory.get("findings", []),
            "successful_payloads": memory.get("successful_payloads", []),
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
            "memory": {"failed_techniques": ["sqli_error"], "notes": [f"crashed: {e}"]},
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
def sqli_error(attack_surface_json: str, reason: str = "") -> str:
    """SQL Injection error-based technique. Triggers DB errors to extract data. Best as initial probe."""
    return _run(run_scan, attack_surface_json)


if __name__ == "__main__":
    mcp.run(transport="stdio")

