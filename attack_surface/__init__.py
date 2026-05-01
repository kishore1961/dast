## __init__.py

from ._config import (
    ZAP_API_KEY, ZAP_BASE_URL, TARGET_URL,
    SPIDER_MAX_DURATION, AJAX_SPIDER_MAX_DURATION,
    MAX_ZAP_MESSAGES, MESSAGE_BATCH_SIZE, CLEAR_ZAP_SESSION,
    BROWSER_ENGINE, SURFACES_DIR, log,
)
from ._patterns import (
    IDOR_PATTERNS, SSRF_PATTERNS, AUTH_PATTERNS,
    SENSITIVE_FILE_PATTERNS, TECH_PATTERNS, SECRET_PATTERNS,
    DOM_XSS_SINKS, DOM_XSS_SOURCES,
)
from ._zap import ZapAPI, zap
from ._helpers import (
    SurfaceTracker, _in_scope, _full_url, _url_type,
    _extract_params_from_body, _is_numeric_id, _calculate_entropy,
)
from ._storage import (
    get_attack_surface, list_available_surfaces, clear_surfaces_cache,
)
from .discovery import (
    browse_through_zap, zap_spider, wait_passive_scan, run_discovery,
)
from .extractors_original import (
    extract_forms, extract_get_params, extract_post_endpoints,
    extract_cookies_surface, extract_headers, extract_api_endpoints,
    extract_js_files, extract_all_urls, extract_zap_params, extract_redirects,
)
from .extractors_owasp import (
    extract_idor_candidates, extract_ssrf_candidates,
    extract_javascript_analysis, extract_serialized_data,
    extract_cors_analysis, extract_technology, extract_csrf_analysis,
    extract_auth_endpoints, extract_error_responses,
    extract_mass_assignment, extract_endpoint_methods,
)
from .extractors_gap import (
    extract_xml_xxe_candidates, extract_graphql_schema,
    extract_sensitive_files, extract_field_classifications,
    extract_prototype_pollution_candidates, extract_rate_limit_info,
    extract_robots_sitemap, extract_openapi_schema,
    extract_race_condition_candidates, extract_clickjacking_candidates,
)
from .extractors_derived import (
    extract_file_uploads, extract_hidden_fields,
    extract_js_secrets, extract_js_dom_xss_sinks, extract_js_dom_xss_sources,
    extract_js_api_endpoints_in_js, extract_js_libraries,
    extract_js_postmessage_issues, extract_js_websocket_urls,
    extract_js_service_workers, extract_js_missing_sri,
)
from .orchestration import (
    run_extraction, generate_summary, extract_all_attack_surfaces,
)
from .cli import (
    print_available_surfaces, export_surface_to_file,
    get_high_risk_findings, main,
)
