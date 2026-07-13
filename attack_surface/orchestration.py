## orchestration.py
#
# Reconstructed: as committed, this file was an exact byte-for-byte duplicate of
# extractors_owasp.py (confirmed via diff), so `run_extraction`, `generate_summary`,
# and `extract_all_attack_surfaces` — the functions attack_surface/__init__.py and
# main.py import from here — did not exist anywhere in the repo. This is the missing
# orchestration glue that calls the extractor functions that already exist elsewhere
# in this package; it introduces no new scanning/attack logic of its own.

import asyncio
import json
import os
from typing import Any, Dict, List, Optional, Union
from urllib.parse import urlparse

from ._config import TARGET_URL, log
from ._storage import _surfaces, _save_surfaces_cache
from .discovery import run_discovery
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
from .extractors_derived import (
    extract_file_uploads, extract_hidden_fields,
    extract_js_secrets, extract_js_dom_xss_sinks, extract_js_dom_xss_sources,
    extract_js_api_endpoints_in_js, extract_js_libraries,
    extract_js_postmessage_issues, extract_js_websocket_urls,
    extract_js_service_workers, extract_js_missing_sri,
)

# The 4 surface types main_attack.py currently supports (config_agent.py's
# SURFACE_TYPE_TOOLS keys are forms/params/cookies/endpoint). Extraction defaults
# to just these — cheap, fast, and matched to what can actually be tested today.
# Pass categories="all" to run the full ~30-extractor battery for future expansion.
CORE_CATEGORIES = ["forms", "get_parameters", "cookies", "post_endpoints"]

_CORE_EXTRACTORS = {
    "forms": extract_forms,
    "get_parameters": extract_get_params,
    "post_endpoints": extract_post_endpoints,
    "cookies": extract_cookies_surface,
}


def _run_safe(name: str, fn, *args, **kwargs):
    """Run one extractor, storing its result under `name` in the shared surface
    cache. A single extractor failing (network error, unexpected page shape,
    etc.) must not abort the rest of the extraction run."""
    try:
        result = fn(*args, **kwargs)
    except Exception as e:
        log.warning(f"  ⚠ Extractor '{name}' failed: {e}")
        result = [] if fn not in (extract_headers, extract_zap_params, extract_javascript_analysis,
                                   extract_cors_analysis, extract_technology, extract_csrf_analysis) else {}
    _surfaces[name] = result
    count = len(result) if isinstance(result, (list, dict)) else "n/a"
    log.info(f"  ✓ {name}: {count}")
    return result


def run_extraction(target: str, categories: Union[List[str], str, None] = None) -> Dict[str, Any]:
    """Run attack-surface extractors against `target`, populating and returning
    the shared surface cache (attack_surface._storage._surfaces).

    `categories` selects which extractors to run:
      - None (default): CORE_CATEGORIES only (forms/get_parameters/cookies/post_endpoints)
      - "all": the full ~30-extractor battery (original + OWASP + derived)
      - an explicit list of category names: e.g. ["forms", "technology"]
    """
    if categories == "all":
        return _run_full_extraction(target)

    categories = categories if categories is not None else CORE_CATEGORIES
    log.info(f"Running attack surface extraction for {target} (categories={categories})")

    run_discovery(target)

    for name in categories:
        fn = _CORE_EXTRACTORS.get(name)
        if fn is None:
            log.warning(f"  ⚠ Unknown extraction category '{name}', skipping")
            continue
        _run_safe(name, fn, target)

    _save_surfaces_cache()
    return dict(_surfaces)


def _run_full_extraction(target: str) -> Dict[str, Any]:
    """Run every attack-surface extractor against `target` (categories="all")."""
    log.info(f"Running FULL attack surface extraction for {target}")

    run_discovery(target)

    # Original surfaces (map: extractor -> storage key, per attack_surface/cli.py's
    # "Original (10)" category list)
    forms = _run_safe("forms", extract_forms, target)
    _run_safe("get_parameters", extract_get_params, target)
    _run_safe("post_endpoints", extract_post_endpoints, target)
    _run_safe("cookies", extract_cookies_surface, target)
    _run_safe("headers", extract_headers, target)
    _run_safe("api_endpoints", extract_api_endpoints, target)
    _run_safe("javascript_files", extract_js_files, target)
    _run_safe("urls", extract_all_urls, target)
    _run_safe("zap_parameters", extract_zap_params, target)
    _run_safe("redirects", extract_redirects, target)

    # OWASP-mapped surfaces ("OWASP-Mapped (11)" category list)
    _run_safe("idor_candidates", extract_idor_candidates, target)
    _run_safe("ssrf_candidates", extract_ssrf_candidates, target)
    js_analysis = _run_safe("javascript_analysis", extract_javascript_analysis, target)
    _run_safe("serialized_data", extract_serialized_data, target)
    _run_safe("cors_analysis", extract_cors_analysis, target)
    _run_safe("technology", extract_technology, target)
    _run_safe("csrf_analysis", extract_csrf_analysis, target)
    _run_safe("auth_endpoints", extract_auth_endpoints, target)
    _run_safe("error_responses", extract_error_responses, target)
    _run_safe("mass_assignment", extract_mass_assignment, target)
    _run_safe("endpoint_methods", extract_endpoint_methods, target)

    # Form-derived surfaces ("Form-Derived (2)")
    _run_safe("file_uploads", extract_file_uploads, forms if isinstance(forms, list) else [])
    _run_safe("hidden_fields", extract_hidden_fields, forms if isinstance(forms, list) else [])

    # JS-derived surfaces ("JS Sub-Surfaces (9)") — derived from javascript_analysis
    js_analysis = js_analysis if isinstance(js_analysis, dict) else {}
    _run_safe("js_secrets", extract_js_secrets, js_analysis)
    _run_safe("js_dom_xss_sinks", extract_js_dom_xss_sinks, js_analysis)
    _run_safe("js_dom_xss_sources", extract_js_dom_xss_sources, js_analysis)
    _run_safe("js_api_endpoints_in_js", extract_js_api_endpoints_in_js, js_analysis)
    _run_safe("js_libraries", extract_js_libraries, js_analysis)
    _run_safe("js_postmessage_issues", extract_js_postmessage_issues, js_analysis)
    _run_safe("js_websocket_urls", extract_js_websocket_urls, js_analysis)
    _run_safe("js_service_workers", extract_js_service_workers, js_analysis)
    _run_safe("js_missing_sri", extract_js_missing_sri, js_analysis)

    _save_surfaces_cache()
    return dict(_surfaces)


def generate_summary(surfaces: Dict[str, Any]) -> Dict[str, Any]:
    """Build a small counts-by-category summary of an extraction run."""
    summary: Dict[str, Any] = {}
    for name, data in surfaces.items():
        if isinstance(data, list):
            summary[name] = len(data)
        elif isinstance(data, dict):
            summary[name] = f"dict({len(data)} keys)"
        else:
            summary[name] = "n/a"
    return summary


async def extract_all_attack_surfaces(
    target: str = None,
    categories: Union[List[str], str, None] = None,
) -> Dict[str, Any]:
    """Entry point used by main.py.

    Runs extraction (synchronous, ZAP/requests-bound work) in a thread so the
    caller can `await`/`asyncio.run()` it, then writes the combined result to
    Output/<hostname>/attack_surface.json — the flat file main.py and
    zap.tagger.run_tagger() expect — in addition to the per-surface files
    under Output/<hostname>/attack_surface/*.json that
    _storage._save_surfaces_cache() already writes.

    See run_extraction() for what `categories` accepts — defaults to
    CORE_CATEGORIES (forms/get_parameters/cookies/post_endpoints).
    """
    target = target or TARGET_URL
    loop = asyncio.get_event_loop()
    surfaces = await loop.run_in_executor(None, run_extraction, target, categories)

    summary = generate_summary(surfaces)
    log.info(f"Extraction summary: {summary}")

    hostname = urlparse(target).netloc
    script_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    output_dir = os.path.join(script_dir, "Output", hostname)
    os.makedirs(output_dir, exist_ok=True)
    combined_path = os.path.join(output_dir, "attack_surface.json")
    with open(combined_path, "w", encoding="utf-8") as f:
        json.dump(surfaces, f, indent=2, default=str, ensure_ascii=False)
    log.info(f"Wrote combined attack surface to {combined_path}")

    return surfaces
