## extactors_derived.py

def extract_file_uploads(forms: list) -> list:
    """Extract forms with file upload capability."""
    return [f for f in forms if f.get("has_file_upload")]


def extract_hidden_fields(forms: list) -> list:
    """Extract forms with hidden fields."""
    return [f for f in forms if f.get("has_hidden_fields")]


def extract_js_secrets(js_analysis: dict) -> list:
    """Extract secrets found in JavaScript."""
    return js_analysis.get("secrets", [])


def extract_js_dom_xss_sinks(js_analysis: dict) -> list:
    """Extract DOM XSS sinks from JavaScript analysis."""
    return js_analysis.get("dom_xss_sinks", [])


def extract_js_dom_xss_sources(js_analysis: dict) -> list:
    """Extract DOM XSS sources from JavaScript analysis."""
    return js_analysis.get("dom_xss_sources", [])


def extract_js_api_endpoints_in_js(js_analysis: dict) -> list:
    """Extract API endpoints found in JavaScript."""
    return js_analysis.get("api_endpoints_in_js", [])


def extract_js_libraries(js_analysis: dict) -> list:
    """Extract JavaScript libraries detected."""
    return js_analysis.get("libraries", [])


def extract_js_postmessage_issues(js_analysis: dict) -> list:
    """Extract postMessage security issues."""
    return js_analysis.get("postmessage_issues", [])


def extract_js_websocket_urls(js_analysis: dict) -> list:
    """Extract WebSocket URLs from JavaScript."""
    return js_analysis.get("websocket_urls", [])


def extract_js_service_workers(js_analysis: dict) -> list:
    """Extract service worker registrations."""
    return js_analysis.get("service_workers", [])


def extract_js_missing_sri(js_analysis: dict) -> list:
    """Extract scripts missing Subresource Integrity."""
    return js_analysis.get("missing_sri", [])