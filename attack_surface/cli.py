### cli.py

import os
import json
from ._config import _OUTPUT_DIR, log
from ._storage import get_attack_surface, list_available_surfaces
from . import _storage
from .orchestration import extract_all_attack_surfaces


def print_available_surfaces():
    """Print all available attack surface names."""
    surfaces = list_available_surfaces()

    print(f"\n{'═'*60}")
    print("  AVAILABLE ATTACK SURFACES")
    print(f"{'═'*60}")

    if not surfaces:
        print("  No surfaces in cache. Run extract_all_attack_surfaces() first.")
        return

    categories = {
        "Original (10)": ["forms", "get_parameters", "post_endpoints", "cookies",
                          "headers", "api_endpoints", "javascript_files", "urls",
                          "zap_parameters", "redirects"],
        "OWASP-Mapped (11)": ["idor_candidates", "ssrf_candidates", "javascript_analysis",
                              "serialized_data", "cors_analysis", "technology", "csrf_analysis",
                              "auth_endpoints", "error_responses", "mass_assignment", "endpoint_methods"],
        "Gap-Fillers (10)": ["xml_xxe_candidates", "graphql_schema", "sensitive_files",
                             "field_classifications", "prototype_pollution_candidates",
                             "rate_limit_info", "robots_sitemap", "openapi_schema",
                             "race_condition_candidates", "clickjacking_candidates"],
        "Form-Derived (2)": ["file_uploads", "hidden_fields"],
        "JS Sub-Surfaces (9)": ["js_secrets", "js_dom_xss_sinks", "js_dom_xss_sources",
                                "js_api_endpoints_in_js", "js_libraries", "js_postmessage_issues",
                                "js_websocket_urls", "js_service_workers", "js_missing_sri"],
    }

    for category, names in categories.items():
        print(f"\n  {category}:")
        for name in names:
            if name in surfaces:
                data = get_attack_surface(name)
                count = len(data) if isinstance(data, list) else "dict"
                print(f"    ✓ {name:35s} [{count}]")
            else:
                print(f"    ✗ {name:35s} [not extracted]")

    print(f"\n{'═'*60}\n")


def export_surface_to_file(name: str, output_path: str = None):
    """Export a specific surface to a JSON file."""
    data = get_attack_surface(name)

    if not data:
        log.warning(f"Surface '{name}' is empty or not found")
        return False

    if output_path is None:
        output_path = os.path.join(_OUTPUT_DIR, f"{name}.json")

    try:
        with open(output_path, 'w') as f:
            json.dump(data, f, indent=2, default=str)
        log.info(f"Exported {name} to {output_path}")
        return True
    except Exception as e:
        log.error(f"Failed to export: {e}")
        return False


def get_high_risk_findings() -> dict:
    """Get all high and critical risk findings."""
    _storage._load_surfaces_cache()

    findings = {
        "critical": [],
        "high": []
    }

    risk_surfaces = [
        "idor_candidates", "ssrf_candidates", "serialized_data",
        "error_responses", "mass_assignment", "xml_xxe_candidates",
        "prototype_pollution_candidates", "race_condition_candidates",
        "clickjacking_candidates", "js_secrets"
    ]

    for surface_name in risk_surfaces:
        data = _storage._surfaces.get(surface_name, [])
        if isinstance(data, list):
            for item in data:
                if isinstance(item, dict):
                    risk = item.get("risk", "").lower()
                    if risk == "critical":
                        findings["critical"].append({
                            "surface": surface_name,
                            "finding": item
                        })
                    elif risk == "high":
                        findings["high"].append({
                            "surface": surface_name,
                            "finding": item
                        })

    # Add CORS misconfigurations
    cors = _storage._surfaces.get("cors_analysis", {})
    if isinstance(cors, dict):
        for misconfig in cors.get("misconfigured", []):
            risk = misconfig.get("risk", "").lower()
            if risk in ["critical", "high"]:
                findings[risk].append({
                    "surface": "cors_analysis",
                    "finding": misconfig
                })

    # Add CSRF issues
    csrf = _storage._surfaces.get("csrf_analysis", {})
    if isinstance(csrf, dict):
        for form in csrf.get("unprotected_forms", []):
            findings["high"].append({
                "surface": "csrf_analysis",
                "finding": {**form, "issue": "Form without CSRF protection"}
            })

    return findings


# ═════════════════════════════════════════════════════════════════
# MAIN ENTRY POINT
# ═════════════════════════════════════════════════════════════════

def main():
    """Main entry point for CLI usage."""
    import sys

    if len(sys.argv) > 1:
        command = sys.argv[1].lower()

        if command == "list":
            print_available_surfaces()
            return

        elif command == "export" and len(sys.argv) > 2:
            surface_name = sys.argv[2]
            output_path = sys.argv[3] if len(sys.argv) > 3 else None
            export_surface_to_file(surface_name, output_path)
            return

        elif command == "risks":
            findings = get_high_risk_findings()
            print(f"\n{'═'*60}")
            print("  HIGH RISK FINDINGS")
            print(f"{'═'*60}")
            print(f"\n  Critical: {len(findings['critical'])}")
            for f in findings['critical'][:10]:
                print(f"    • [{f['surface']}] {f['finding'].get('url', f['finding'].get('type', 'N/A'))}")
            print(f"\n  High: {len(findings['high'])}")
            for f in findings['high'][:10]:
                print(f"    • [{f['surface']}] {f['finding'].get('url', f['finding'].get('type', 'N/A'))}")
            return

        elif command == "help":
            print("""
Usage: python surface_extractor.py [command]

Commands:
    (none)      Run full extraction
    list        List available surfaces in cache
    export      Export a surface: export <name> [output_path]
    risks       Show high-risk findings
    help        Show this help message

Environment Variables:
    TARGET_URL              Target URL to scan
    ZAP_API_KEY             ZAP API key
    ZAP_URL                 ZAP base URL (default: http://127.0.0.1:8080)
    MAX_ZAP_MESSAGES        Max messages to fetch (default: 5000)
    CLEAR_ZAP_SESSION       Clear ZAP session before scan (default: false)
""")
            return

    # Default: run full extraction
    extract_all_attack_surfaces()


if __name__ == "__main__":
    main()