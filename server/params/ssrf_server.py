
### ssrf_params_scanner.py

# servers/ssrf_server.py
import json
import sys
import io
from datetime import datetime
from mcp.server.fastmcp import FastMCP

from pentesting_tools.ssrf.ssrf_scanner import run_ssrf_scan as actual_scan

mcp = FastMCP("SSRF Server")


class ScanContext:
    def __init__(self):
        self.results = []

    def store_result(self, surface: dict, env: dict, memory: dict, response: dict):
        self.results.append({
            "tool": "ssrf",
            "target": surface.get("url", ""),
            "method": surface.get("method", "GET"),
            "param": surface.get("param", ""),
            "original_value": surface.get("value", ""),
            "risk": surface.get("risk", "unknown"),
            "ssrf_type": env.get("vulnerability_status", {}).get("ssrf_type", "unknown"),
            "static_response": env.get("vulnerability_status", {}).get("static_response", False),
            "vulnerable": response.get("vulnerable", False),
            "confidence": response.get("confidence", "low"),
            "max_severity": response.get("max_severity"),
            "severity_counts": response.get("conclusions", {}).get("severity_counts", {}),
            "total_findings": response.get("conclusions", {}).get("total_findings", 0),
            "layer1_findings": response.get("conclusions", {}).get("layer1_findings", 0),
            "layer2_findings": response.get("conclusions", {}).get("layer2_findings", 0),
            "layer3_findings": response.get("conclusions", {}).get("layer3_findings", 0),
            "modules_run": response.get("conclusions", {}).get("modules_run", 0),
            "modules_successful": response.get("conclusions", {}).get("modules_successful", 0),
            "cloud_metadata_accessible": memory.get("ssrf_knowledge", {}).get("cloud_metadata_accessible", False),
            "internal_network_accessible": memory.get("ssrf_knowledge", {}).get("internal_network_accessible", False),
            "file_read_possible": memory.get("ssrf_knowledge", {}).get("file_read_possible", False),
            "docker_available": env.get("docker_status", {}).get("available", False),
            "findings": memory.get("all_findings", []),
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
            "memory": {"failed_techniques": ["ssrf"], "notes": [f"crashed: {e}"]},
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
def ssrf_scan(attack_surface_json: str, reason: str = "") -> str:
    """
    Server-Side Request Forgery (SSRF) vulnerability scanner.

    Three-layer scanning approach:
      Layer 1 — Own verification payloads (quick baseline)
      Layer 2 — SSRFmap via Docker (deep exploitation per module)
      Layer 3 — Output and stdout analysis for leaked data

    Layer 1 verification payloads (22 payloads):
    - Cloud metadata: AWS (169.254.169.254), GCP (metadata.google.internal), Azure
    - Localhost variants: 127.0.0.1, [::1], decimal (2130706433), hex (0x7f000001),
      octal (0177.0.0.1), short (127.1)
    - Bypass techniques: @ trick, nip.io DNS rebinding
    - Internal networks: Docker gateway (172.17.0.1), 10.x, 192.168.x
    - Protocol handlers: file:///etc/passwd, dict://, gopher://
    - Baseline comparison: response diff, status diff, timing analysis

    Layer 2 SSRFmap modules (18 modules via Docker):
    - Cloud: aws, gce, digitalocean, alibaba
    - Infrastructure: docker, networkscan, portscan
    - Databases: redis, memcache, mysql, postgres
    - Services: fastcgi, smtp, tomcat, consul, github, zabbix
    - File read: readfiles

    Layer 3 analysis:
    - Output directory file scanning for leaked data
    - Combined stdout analysis for sensitive indicators
    - Pattern matching: credentials, config files, metadata, environment vars

    Detects: reflected SSRF (response changes) vs blind SSRF (static response).
    Reports: cloud metadata access, internal network access, file read capability.

    Input: JSON string with SSRF endpoint surface containing:
        - url: Full URL with injectable parameter and its current value
        - method: HTTP method (GET or POST)
        - param: Parameter name to inject SSRF payloads into
        - value: Original/legitimate parameter value (used for baseline)
        - risk: Risk level hint from discovery phase (optional)
        - type: Surface type e.g. "query_parameter" (optional)

    Returns: JSON with env, memory, response, stdout
        - env: Target state (vulnerability status, SSRF type, layer summary, Docker status)
        - memory: All findings across 3 layers, SSRF knowledge, module details
        - response: Final verdict (vulnerable/not, SSRF type, severity, confidence)
        - stdout: Captured terminal output for debugging
    """
    return _run(run_scan, attack_surface_json)


if __name__ == "__main__":
    mcp.run(transport="stdio")

