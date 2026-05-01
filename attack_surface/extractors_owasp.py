## extractors_owasp.py

import re
import json
import hashlib
from collections import defaultdict
from urllib.parse import urlparse, urljoin, parse_qs, unquote

from bs4 import BeautifulSoup

from ._config import log
from ._zap import zap
from ._helpers import SurfaceTracker, _in_scope, _full_url, _is_numeric_id, _calculate_entropy, _extract_params_from_body
from ._patterns import IDOR_PATTERNS, SSRF_PATTERNS, AUTH_PATTERNS, TECH_PATTERNS, SECRET_PATTERNS, DOM_XSS_SINKS, DOM_XSS_SOURCES
from .extractors_original import extract_forms, extract_js_files, extract_cookies_surface


def extract_idor_candidates(target: str, messages: list = None) -> list:
    """Extract potential IDOR vulnerabilities (Insecure Direct Object References)."""
    candidates, tracker = [], SurfaceTracker()
    msgs = messages if messages is not None else zap.messages(baseurl=target)

    idor_regex = re.compile('|'.join(IDOR_PATTERNS), re.I)

    # Check URLs for IDOR patterns
    for url in zap.urls(baseurl=target):
        if not _in_scope(url, target):
            continue

        parsed = urlparse(url)
        path_parts = parsed.path.split('/')

        # Check path segments for numeric IDs
        for i, part in enumerate(path_parts):
            if _is_numeric_id(part) and i > 0:
                prev_part = path_parts[i-1] if i > 0 else ""
                key = f"IDOR_PATH|{parsed.path}|{i}"
                if not tracker.is_duplicate(key):
                    candidates.append({
                        "type": "path_parameter",
                        "url": url,
                        "position": i,
                        "context": prev_part,
                        "value": part,
                        "risk": "high" if any(x in prev_part.lower() for x in ["user", "account", "profile", "order"]) else "medium"
                    })

        # Check query parameters
        if parsed.query:
            qs = parse_qs(parsed.query)
            for param, values in qs.items():
                if idor_regex.search(param):
                    for val in values:
                        if _is_numeric_id(val):
                            key = f"IDOR_QUERY|{parsed.path}|{param}"
                            if not tracker.is_duplicate(key):
                                candidates.append({
                                    "type": "query_parameter",
                                    "url": url,
                                    "param": param,
                                    "value": val,
                                    "risk": "high"
                                })

    # Check POST bodies
    for msg in msgs:
        try:
            rh = msg.get("requestHeader", "")
            rb = msg.get("requestBody", "")

            if not rb:
                continue

            um = re.match(r"(\w+)\s+(\S+)", rh)
            if not um:
                continue

            method, path = um.group(1), um.group(2)
            full = _full_url(path, rh, target)

            if not _in_scope(full, target):
                continue

            ct_m = re.search(r"Content-Type:\s*([^\r\n;]+)", rh, re.I)
            ct = ct_m.group(1).strip() if ct_m else ""

            params = _extract_params_from_body(rb, ct)

            if isinstance(params, dict):
                for param, val in params.items():
                    if idor_regex.search(param) and isinstance(val, str) and _is_numeric_id(val):
                        key = f"IDOR_BODY|{path}|{param}"
                        if not tracker.is_duplicate(key):
                            candidates.append({
                                "type": "body_parameter",
                                "url": full,
                                "method": method,
                                "param": param,
                                "value": val,
                                "content_type": ct,
                                "risk": "high"
                            })
        except:
            continue

    return candidates


def extract_ssrf_candidates(target: str, messages: list = None) -> list:
    """Extract potential SSRF vulnerabilities."""
    candidates, tracker = [], SurfaceTracker()
    msgs = messages if messages is not None else zap.messages(baseurl=target)

    ssrf_regex = re.compile('|'.join(SSRF_PATTERNS), re.I)
    url_value_regex = re.compile(r'^https?://|^//|^/[a-zA-Z]|^\w+\.\w+')

    for msg in msgs:
        try:
            rh = msg.get("requestHeader", "")
            rb = msg.get("requestBody", "")

            um = re.match(r"(\w+)\s+(\S+)", rh)
            if not um:
                continue

            method, path = um.group(1), um.group(2)
            full = _full_url(path, rh, target)

            if not _in_scope(full, target):
                continue

            parsed = urlparse(full)

            # Check query parameters
            if parsed.query:
                qs = parse_qs(parsed.query)
                for param, values in qs.items():
                    if ssrf_regex.search(param):
                        for val in values:
                            decoded = unquote(val)
                            if url_value_regex.match(decoded):
                                key = f"SSRF_QUERY|{parsed.path}|{param}"
                                if not tracker.is_duplicate(key):
                                    candidates.append({
                                        "type": "query_parameter",
                                        "url": full,
                                        "method": method,
                                        "param": param,
                                        "value": decoded[:200],
                                        "risk": "high" if "://" in decoded else "medium"
                                    })

            # Check POST body
            if rb and method in ("POST", "PUT", "PATCH"):
                ct_m = re.search(r"Content-Type:\s*([^\r\n;]+)", rh, re.I)
                ct = ct_m.group(1).strip() if ct_m else ""
                params = _extract_params_from_body(rb, ct)

                if isinstance(params, dict):
                    for param, val in params.items():
                        if ssrf_regex.search(param) and isinstance(val, str):
                            decoded = unquote(val)
                            if url_value_regex.match(decoded):
                                key = f"SSRF_BODY|{path}|{param}"
                                if not tracker.is_duplicate(key):
                                    candidates.append({
                                        "type": "body_parameter",
                                        "url": full,
                                        "method": method,
                                        "param": param,
                                        "value": decoded[:200],
                                        "content_type": ct,
                                        "risk": "high"
                                    })
        except:
            continue

    return candidates


def extract_javascript_analysis(target: str, messages: list = None) -> dict:
    """Deep JavaScript analysis - main function that populates JS sub-surfaces."""
    msgs = messages if messages is not None else zap.messages(baseurl=target)

    analysis = {
        "total_files": 0,
        "total_size_kb": 0,
        "secrets": [],
        "dom_xss_sinks": [],
        "dom_xss_sources": [],
        "api_endpoints_in_js": [],
        "libraries": [],
        "postmessage_issues": [],
        "websocket_urls": [],
        "service_workers": [],
        "missing_sri": []
    }

    js_files = extract_js_files(target, messages)
    analysis["total_files"] = len(js_files)

    # Known library patterns
    library_patterns = {
        "jquery": r"jquery[.-](\d+\.\d+(?:\.\d+)?)",
        "react": r"react[.-](\d+\.\d+(?:\.\d+)?)",
        "angular": r"angular[.-](\d+\.\d+(?:\.\d+)?)",
        "vue": r"vue[.-](\d+\.\d+(?:\.\d+)?)",
        "lodash": r"lodash[.-](\d+\.\d+(?:\.\d+)?)",
        "moment": r"moment[.-](\d+\.\d+(?:\.\d+)?)",
        "axios": r"axios[.-](\d+\.\d+(?:\.\d+)?)",
        "bootstrap": r"bootstrap[.-](\d+\.\d+(?:\.\d+)?)",
    }

    api_patterns = [
        r'["\'](?:https?:)?//[^"\']+/api/[^"\']*["\']',
        r'["\'](?:https?:)?//[^"\']+/v\d+/[^"\']*["\']',
        r'fetch\s*\(\s*["\'][^"\']+["\']',
        r'axios\.[a-z]+\s*\(\s*["\'][^"\']+["\']',
        r'\$\.(ajax|get|post)\s*\(\s*["\'][^"\']+["\']',
        r'XMLHttpRequest[^;]+open\s*\([^,]+,\s*["\'][^"\']+["\']',
    ]

    processed_js = set()

    for msg in msgs:
        try:
            rh = msg.get("responseHeader", "")
            qh = msg.get("requestHeader", "")
            rb = msg.get("responseBody", "")

            if not rb:
                continue

            um = re.match(r"\w+\s+(\S+)", qh)
            if not um:
                continue

            full_url = _full_url(um.group(1), qh, target)

            # Check if it's JavaScript
            is_js = "javascript" in rh.lower() or full_url.lower().endswith(".js")
            is_html = "text/html" in rh.lower()

            if not is_js and not is_html:
                continue

            if not _in_scope(full_url, target):
                continue

            content = rb
            analysis["total_size_kb"] += len(content) / 1024

            # Skip if already processed
            content_hash = hashlib.md5(content.encode()[:5000]).hexdigest()
            if content_hash in processed_js:
                continue
            processed_js.add(content_hash)

            # Extract secrets
            for pattern, secret_type in SECRET_PATTERNS:
                for match in re.finditer(pattern, content, re.I):
                    secret_val = match.group(1) if match.lastindex else match.group(0)
                    if len(secret_val) > 8 and _calculate_entropy(secret_val) > 3.0:
                        analysis["secrets"].append({
                            "type": secret_type,
                            "file": full_url,
                            "value": secret_val[:50] + "..." if len(secret_val) > 50 else secret_val,
                            "context": content[max(0, match.start()-20):match.end()+20][:100]
                        })

            # Find DOM XSS sinks
            for sink_pattern in DOM_XSS_SINKS:
                for match in re.finditer(sink_pattern, content):
                    line_start = content.rfind('\n', 0, match.start()) + 1
                    line_end = content.find('\n', match.end())
                    line = content[line_start:line_end if line_end > 0 else match.end()+50]

                    analysis["dom_xss_sinks"].append({
                        "sink": match.group(0),
                        "file": full_url,
                        "line_preview": line.strip()[:150],
                        "position": match.start()
                    })

            # Find DOM XSS sources
            for source_pattern in DOM_XSS_SOURCES:
                for match in re.finditer(source_pattern, content):
                    analysis["dom_xss_sources"].append({
                        "source": match.group(0),
                        "file": full_url,
                        "position": match.start()
                    })

            # Find API endpoints in JS
            for api_pattern in api_patterns:
                for match in re.finditer(api_pattern, content):
                    endpoint = match.group(0)
                    # Extract just the URL
                    url_match = re.search(r'["\']([^"\']+)["\']', endpoint)
                    if url_match:
                        analysis["api_endpoints_in_js"].append({
                            "endpoint": url_match.group(1),
                            "file": full_url,
                            "context": endpoint[:100]
                        })

            # Detect libraries
            for lib, pattern in library_patterns.items():
                for match in re.finditer(pattern, content, re.I):
                    version = match.group(1) if match.lastindex else "unknown"
                    analysis["libraries"].append({
                        "library": lib,
                        "version": version,
                        "file": full_url
                    })

            # Also check filename for library detection
            for lib in library_patterns.keys():
                if lib in full_url.lower():
                    ver_match = re.search(r'(\d+\.\d+(?:\.\d+)?)', full_url)
                    if not any(l["library"] == lib and l["file"] == full_url for l in analysis["libraries"]):
                        analysis["libraries"].append({
                            "library": lib,
                            "version": ver_match.group(1) if ver_match else "unknown",
                            "file": full_url
                        })

            # Find postMessage usage
            postmessage_patterns = [
                r'postMessage\s*\([^)]+\)',
                r'addEventListener\s*\(\s*["\']message["\']',
                r'onmessage\s*=',
            ]
            for pm_pattern in postmessage_patterns:
                for match in re.finditer(pm_pattern, content):
                    # Check if origin validation is missing
                    context = content[max(0, match.start()-100):min(len(content), match.end()+200)]
                    has_origin_check = 'origin' in context.lower() and ('===' in context or '==' in context)

                    analysis["postmessage_issues"].append({
                        "pattern": match.group(0)[:50],
                        "file": full_url,
                        "has_origin_check": has_origin_check,
                        "risk": "low" if has_origin_check else "high"
                    })

            # Find WebSocket URLs
            ws_patterns = [
                r'new\s+WebSocket\s*\(\s*["\']([^"\']+)["\']',
                r'wss?://[^\s"\'<>]+',
            ]
            for ws_pattern in ws_patterns:
                for match in re.finditer(ws_pattern, content):
                    ws_url = match.group(1) if match.lastindex else match.group(0)
                    if ws_url.startswith("ws"):
                        analysis["websocket_urls"].append({
                            "url": ws_url,
                            "file": full_url
                        })

            # Find service worker registrations
            sw_pattern = r'navigator\.serviceWorker\.register\s*\(\s*["\']([^"\']+)["\']'
            for match in re.finditer(sw_pattern, content):
                analysis["service_workers"].append({
                    "worker_url": match.group(1),
                    "file": full_url
                })

            # Check HTML for missing SRI on scripts
            if is_html:
                soup = BeautifulSoup(content, "html.parser")
                for script in soup.find_all("script", src=True):
                    src = script.get("src", "")
                    integrity = script.get("integrity", "")
                    crossorigin = script.get("crossorigin", "")

                    # External scripts should have SRI
                    if src.startswith(("http://", "https://", "//")):
                        if not integrity:
                            analysis["missing_sri"].append({
                                "script_src": src,
                                "page": full_url,
                                "has_crossorigin": bool(crossorigin)
                            })
        except:
            continue

    # Deduplicate
    analysis["secrets"] = list({json.dumps(s, sort_keys=True): s for s in analysis["secrets"]}.values())
    analysis["dom_xss_sinks"] = list({f"{s['sink']}|{s['file']}": s for s in analysis["dom_xss_sinks"]}.values())
    analysis["dom_xss_sources"] = list({f"{s['source']}|{s['file']}": s for s in analysis["dom_xss_sources"]}.values())
    analysis["api_endpoints_in_js"] = list({s['endpoint']: s for s in analysis["api_endpoints_in_js"]}.values())
    analysis["libraries"] = list({f"{l['library']}|{l['version']}": l for l in analysis["libraries"]}.values())
    analysis["postmessage_issues"] = list({f"{p['pattern']}|{p['file']}": p for p in analysis["postmessage_issues"]}.values())
    analysis["websocket_urls"] = list({w['url']: w for w in analysis["websocket_urls"]}.values())

    return analysis


def extract_serialized_data(target: str, messages: list = None) -> list:
    """Extract serialized data patterns (Java, PHP, .NET, etc.)."""
    candidates, tracker = [], SurfaceTracker()
    msgs = messages if messages is not None else zap.messages(baseurl=target)

    serialization_patterns = [
        # Java serialization
        (r'rO0AB', "java_base64", "Java serialized object (base64)"),
        (r'\xac\xed\x00\x05', "java_binary", "Java serialized object (binary)"),

        # PHP serialization
        (r'[aOis]:\d+:', "php_serialize", "PHP serialized object"),
        (r'a:\d+:{', "php_array", "PHP serialized array"),
        (r'O:\d+:"[^"]+"', "php_object", "PHP serialized object"),

        # .NET ViewState
        (r'__VIEWSTATE', "dotnet_viewstate", ".NET ViewState"),
        (r'__EVENTVALIDATION', "dotnet_eventval", ".NET EventValidation"),

        # Python pickle
        (r'\x80\x03', "python_pickle", "Python pickle (protocol 3)"),
        (r'\x80\x04', "python_pickle", "Python pickle (protocol 4)"),
        (r'gASV', "python_pickle_b64", "Python pickle (base64)"),

        # Ruby Marshal
        (r'\x04\x08', "ruby_marshal", "Ruby Marshal"),

        # Node.js node-serialize
        (r'{"rce":"_\$\$ND_FUNC\$\$', "nodejs_serialize", "Node.js node-serialize RCE"),
        (r'_\$\$ND_FUNC\$\$', "nodejs_func", "Node.js serialized function"),
    ]

    for msg in msgs:
        try:
            rh = msg.get("requestHeader", "")
            rb = msg.get("requestBody", "")
            resp_body = msg.get("responseBody", "")

            um = re.match(r"(\w+)\s+(\S+)", rh)
            if not um:
                continue

            method, path = um.group(1), um.group(2)
            full = _full_url(path, rh, target)

            if not _in_scope(full, target):
                continue

            # Check request body
            for pattern, ser_type, description in serialization_patterns:
                if rb and re.search(pattern, rb):
                    key = f"SER_REQ|{path}|{ser_type}"
                    if not tracker.is_duplicate(key):
                        candidates.append({
                            "location": "request_body",
                            "url": full,
                            "method": method,
                            "type": ser_type,
                            "description": description,
                            "sample": rb[:200],
                            "risk": "critical" if "rce" in ser_type.lower() else "high"
                        })

            # Check response body
            for pattern, ser_type, description in serialization_patterns:
                if resp_body and re.search(pattern, resp_body):
                    key = f"SER_RESP|{path}|{ser_type}"
                    if not tracker.is_duplicate(key):
                        candidates.append({
                            "location": "response_body",
                            "url": full,
                            "type": ser_type,
                            "description": description,
                            "sample": resp_body[:200],
                            "risk": "medium"
                        })

            # Check cookies for serialized data
            cookie_match = re.search(r"Cookie:\s*(.+?)[\r\n]", rh, re.I)
            if cookie_match:
                cookies = cookie_match.group(1)
                for pattern, ser_type, description in serialization_patterns:
                    if re.search(pattern, cookies):
                        key = f"SER_COOKIE|{path}|{ser_type}"
                        if not tracker.is_duplicate(key):
                            candidates.append({
                                "location": "cookie",
                                "url": full,
                                "type": ser_type,
                                "description": description,
                                "risk": "critical"
                            })
        except:
            continue

    return candidates


def extract_cors_analysis(target: str, messages: list = None) -> dict:
    """Deep CORS configuration analysis."""
    msgs = messages if messages is not None else zap.messages(baseurl=target)

    analysis = {
        "cors_enabled_endpoints": [],
        "misconfigured": [],
        "wildcard_origins": [],
        "credentials_with_wildcard": [],
        "null_origin_allowed": [],
        "origin_reflection": []
    }

    checked_origins = set()

    for msg in msgs:
        try:
            rh = msg.get("requestHeader", "")
            resp_h = msg.get("responseHeader", "")

            um = re.match(r"\w+\s+(\S+)", rh)
            if not um:
                continue

            full = _full_url(um.group(1), rh, target)
            if not _in_scope(full, target):
                continue

            # Check for CORS headers
            acao = re.search(r"Access-Control-Allow-Origin:\s*([^\r\n]+)", resp_h, re.I)
            acac = re.search(r"Access-Control-Allow-Credentials:\s*([^\r\n]+)", resp_h, re.I)
            acam = re.search(r"Access-Control-Allow-Methods:\s*([^\r\n]+)", resp_h, re.I)
            acah = re.search(r"Access-Control-Allow-Headers:\s*([^\r\n]+)", resp_h, re.I)

            if not acao:
                continue

            origin_val = acao.group(1).strip()
            creds_val = acac.group(1).strip().lower() if acac else "false"

            endpoint_key = urlparse(full).path
            if endpoint_key in checked_origins:
                continue
            checked_origins.add(endpoint_key)

            endpoint_info = {
                "url": full,
                "allow_origin": origin_val,
                "allow_credentials": creds_val == "true",
                "allow_methods": acam.group(1).strip() if acam else "",
                "allow_headers": acah.group(1).strip() if acah else ""
            }

            analysis["cors_enabled_endpoints"].append(endpoint_info)

            # Check for misconfigurations
            if origin_val == "*":
                analysis["wildcard_origins"].append(endpoint_info)
                if creds_val == "true":
                    analysis["credentials_with_wildcard"].append(endpoint_info)
                    analysis["misconfigured"].append({
                        **endpoint_info,
                        "issue": "Wildcard origin with credentials",
                        "risk": "critical"
                    })

            if origin_val.lower() == "null":
                analysis["null_origin_allowed"].append(endpoint_info)
                analysis["misconfigured"].append({
                    **endpoint_info,
                    "issue": "Null origin allowed",
                    "risk": "high"
                })

            # Check if Origin header was reflected
            req_origin = re.search(r"Origin:\s*([^\r\n]+)", rh, re.I)
            if req_origin and req_origin.group(1).strip() == origin_val:
                if origin_val != "*":
                    analysis["origin_reflection"].append(endpoint_info)
                    if creds_val == "true":
                        analysis["misconfigured"].append({
                            **endpoint_info,
                            "issue": "Origin reflection with credentials",
                            "risk": "critical"
                        })
        except:
            continue

    return analysis


def extract_technology(target: str, messages: list = None) -> dict:
    """Detect technologies, frameworks, and versions."""
    msgs = messages if messages is not None else zap.messages(baseurl=target)

    detected = {
        "frameworks": {},
        "servers": {},
        "databases": {},
        "cms": {},
        "languages": {},
        "waf": {},
        "cdn": {},
        "analytics": {},
        "raw_headers": {}
    }

    header_tech_map = {
        "server": "servers",
        "x-powered-by": "languages",
        "x-aspnet-version": "frameworks",
        "x-aspnetmvc-version": "frameworks",
        "x-generator": "cms",
        "x-drupal-cache": "cms",
        "x-varnish": "cdn",
        "cf-ray": "cdn",
        "x-amz-cf-id": "cdn",
        "x-sucuri-id": "waf",
        "x-cdn": "cdn",
    }

    for msg in msgs[:500]:
        try:
            rh = msg.get("requestHeader", "")
            resp_h = msg.get("responseHeader", "")
            resp_body = msg.get("responseBody", "")

            if not _in_scope(rh, target):
                continue

            # Extract from headers
            for header, category in header_tech_map.items():
                match = re.search(rf"{header}:\s*([^\r\n]+)", resp_h, re.I)
                if match:
                    val = match.group(1).strip()
                    detected[category][header] = val
                    detected["raw_headers"][header] = val

            # Detect from response body patterns
            if resp_body:
                content_lower = resp_body.lower()

                for category, techs in TECH_PATTERNS.items():
                    for tech, patterns in techs.items():
                        for pattern in patterns:
                            if re.search(pattern, content_lower, re.I):
                                detected[category][tech] = detected[category].get(tech, 0) + 1
                                break

            # Detect from cookies
            cookie_header = re.search(r"Set-Cookie:\s*(.+?)[\r\n]", resp_h, re.I)
            if cookie_header:
                cookie = cookie_header.group(1).lower()

                cookie_tech_map = {
                    "phpsessid": ("languages", "php"),
                    "jsessionid": ("languages", "java"),
                    "asp.net": ("frameworks", "aspnet"),
                    "laravel_session": ("frameworks", "laravel"),
                    "django": ("frameworks", "django"),
                    "_rails": ("frameworks", "rails"),
                    "connect.sid": ("frameworks", "express"),
                    "wordpress": ("cms", "wordpress"),
                    "wp-settings": ("cms", "wordpress"),
                    "drupal": ("cms", "drupal"),
                }

                for marker, (cat, tech) in cookie_tech_map.items():
                    if marker in cookie:
                        detected[cat][tech] = detected[cat].get(tech, 0) + 1
        except:
            continue

    # Clean up - convert counts to presence
    for category in ["frameworks", "servers", "databases", "cms", "languages"]:
        detected[category] = {k: True if isinstance(v, int) else v for k, v in detected[category].items()}

    return detected


def extract_csrf_analysis(target: str, messages: list = None) -> dict:
    """Analyze CSRF protections."""
    msgs = messages if messages is not None else zap.messages(baseurl=target)

    analysis = {
        "protected_forms": [],
        "unprotected_forms": [],
        "token_patterns": [],
        "samesite_cookies": [],
        "missing_samesite": [],
        "state_changing_without_csrf": []
    }

    csrf_token_names = [
        "csrf", "csrftoken", "csrf_token", "csrfmiddlewaretoken",
        "_token", "authenticity_token", "__requestverificationtoken",
        "x-csrf-token", "x-xsrf-token", "xsrf", "anti-csrf",
        "_csrf", "csrf-token", "anticsrf"
    ]

    forms = extract_forms(target, messages)

    for form in forms:
        has_csrf = False
        csrf_field = None

        for param in form.get("params", []):
            if any(csrf in param.lower() for csrf in csrf_token_names):
                has_csrf = True
                csrf_field = param
                break

        # Check hidden fields for CSRF tokens
        for detail in form.get("param_details", []):
            if detail.get("hidden"):
                name = detail.get("name", "").lower()
                if any(csrf in name for csrf in csrf_token_names):
                    has_csrf = True
                    csrf_field = detail.get("name")
                    break

        form_info = {
            "url": form.get("action_full"),
            "method": form.get("method"),
            "form_id": form.get("form_id"),
            "csrf_field": csrf_field
        }

        if has_csrf:
            analysis["protected_forms"].append(form_info)
            if csrf_field:
                analysis["token_patterns"].append({
                    "field_name": csrf_field,
                    "url": form.get("action_full")
                })
        else:
            if form.get("method", "GET").upper() == "POST":
                analysis["unprotected_forms"].append(form_info)

    # Check state-changing requests without CSRF
    state_changing_methods = ["POST", "PUT", "DELETE", "PATCH"]

    for msg in msgs:
        try:
            rh = msg.get("requestHeader", "")
            rb = msg.get("requestBody", "")

            method_match = re.match(r"(\w+)\s+(\S+)", rh)
            if not method_match:
                continue

            method = method_match.group(1).upper()
            path = method_match.group(2)

            if method not in state_changing_methods:
                continue

            full = _full_url(path, rh, target)
            if not _in_scope(full, target):
                continue

            # Check for CSRF token in request
            has_csrf_header = any(
                re.search(rf"{name}:\s*[^\r\n]+", rh, re.I)
                for name in ["x-csrf-token", "x-xsrf-token", "csrf-token"]
            )

            has_csrf_body = rb and any(
                csrf in rb.lower()
                for csrf in csrf_token_names
            )

            if not has_csrf_header and not has_csrf_body:
                analysis["state_changing_without_csrf"].append({
                    "url": full,
                    "method": method,
                    "risk": "high"
                })
        except:
            continue

    # Check cookie SameSite attributes
    cookies = extract_cookies_surface(target, messages)
    for cookie in cookies:
        samesite = cookie.get("samesite", "not set")
        cookie_info = {
            "name": cookie.get("name"),
            "samesite": samesite
        }

        if samesite.lower() in ["strict", "lax"]:
            analysis["samesite_cookies"].append(cookie_info)
        else:
            analysis["missing_samesite"].append(cookie_info)

    # Deduplicate
    analysis["state_changing_without_csrf"] = list(
        {s["url"]: s for s in analysis["state_changing_without_csrf"]}.values()
    )
    analysis["token_patterns"] = list(
        {t["field_name"]: t for t in analysis["token_patterns"]}.values()
    )

    return analysis


def extract_auth_endpoints(target: str, messages: list = None) -> list:
    """Extract authentication-related endpoints."""
    endpoints, tracker = [], SurfaceTracker()
    msgs = messages if messages is not None else zap.messages(baseurl=target)

    auth_regex = re.compile('|'.join(AUTH_PATTERNS), re.I)

    for msg in msgs:
        try:
            rh = msg.get("requestHeader", "")
            rb = msg.get("requestBody", "")
            resp_h = msg.get("responseHeader", "")

            um = re.match(r"(\w+)\s+(\S+)", rh)
            if not um:
                continue

            method, path = um.group(1), um.group(2)
            full = _full_url(path, rh, target)

            if not _in_scope(full, target):
                continue

            # Check if path matches auth patterns
            if not auth_regex.search(path):
                continue

            key = f"AUTH|{path}|{method}"
            if tracker.is_duplicate(key):
                continue

            # Determine auth type
            auth_type = "unknown"
            for pattern in AUTH_PATTERNS:
                if re.search(pattern, path, re.I):
                    auth_type = pattern.replace(r'\.?', '').replace('?', '')
                    break

            # Extract relevant info
            ct_m = re.search(r"Content-Type:\s*([^\r\n;]+)", rh, re.I)
            ct = ct_m.group(1).strip() if ct_m else ""

            params = []
            if rb:
                body_params = _extract_params_from_body(rb, ct)
                if isinstance(body_params, dict):
                    params = list(body_params.keys())

            # Check response for auth indicators
            resp_code = 0
            code_match = re.search(r"HTTP/\S+\s+(\d+)", resp_h)
            if code_match:
                resp_code = int(code_match.group(1))

            # Check for auth headers
            has_auth_header = bool(re.search(r"Authorization:\s*", rh, re.I))
            has_cookie = bool(re.search(r"Cookie:\s*", rh, re.I))
            sets_cookie = bool(re.search(r"Set-Cookie:\s*", resp_h, re.I))

            endpoints.append({
                "url": full,
                "method": method,
                "auth_type": auth_type,
                "content_type": ct,
                "params": params,
                "response_code": resp_code,
                "has_auth_header": has_auth_header,
                "has_cookie": has_cookie,
                "sets_cookie": sets_cookie,
                "sensitive_params": [p for p in params if any(
                    s in p.lower() for s in ["pass", "pwd", "secret", "key", "token", "auth"]
                )]
            })
        except:
            continue

    return endpoints


def extract_error_responses(target: str, messages: list = None) -> list:
    """Extract error responses that may leak information."""
    errors, tracker = [], SurfaceTracker()
    msgs = messages if messages is not None else zap.messages(baseurl=target)

    error_indicators = [
        # Stack traces
        (r'at\s+[\w.$]+\([\w.]+:\d+\)', "stack_trace", "Java/Kotlin stack trace"),
        (r'File "[^"]+", line \d+', "stack_trace", "Python traceback"),
        (r'at\s+[\w.]+\s+\([^)]+\)', "stack_trace", ".NET stack trace"),
        (r'#\d+\s+\S+\(\d+\):', "stack_trace", "PHP stack trace"),
        (r'at\s+\S+\s+\(\S+:\d+:\d+\)', "stack_trace", "Node.js stack trace"),

        # SQL errors
        (r'SQL syntax.*MySQL', "sql_error", "MySQL error"),
        (r'ORA-\d{5}', "sql_error", "Oracle error"),
        (r'PostgreSQL.*ERROR', "sql_error", "PostgreSQL error"),
        (r'Microsoft SQL.*Server', "sql_error", "MSSQL error"),
        (r'sqlite3\..*Error', "sql_error", "SQLite error"),

        # Path disclosure
        (r'[A-Z]:\\[\w\\]+', "path_disclosure", "Windows path"),
        (r'/(?:var|home|usr|etc|opt)/[\w/]+', "path_disclosure", "Unix path"),

        # Debug info
        (r'DEBUG\s*=\s*True', "debug_mode", "Debug mode enabled"),
        (r'DJANGO_SETTINGS_MODULE', "debug_mode", "Django debug"),
        (r'X-Debug-Token', "debug_mode", "Symfony debug"),

        # Version disclosure
        (r'PHP/[\d.]+', "version_disclosure", "PHP version"),
        (r'Apache/[\d.]+', "version_disclosure", "Apache version"),
        (r'nginx/[\d.]+', "version_disclosure", "Nginx version"),
        (r'Python/[\d.]+', "version_disclosure", "Python version"),
    ]

    error_codes = [400, 401, 403, 404, 405, 500, 501, 502, 503]

    for msg in msgs:
        try:
            rh = msg.get("requestHeader", "")
            resp_h = msg.get("responseHeader", "")
            resp_body = msg.get("responseBody", "")

            um = re.match(r"(\w+)\s+(\S+)", rh)
            if not um:
                continue

            method, path = um.group(1), um.group(2)
            full = _full_url(path, rh, target)

            if not _in_scope(full, target):
                continue

            # Check status code
            code_match = re.search(r"HTTP/\S+\s+(\d+)", resp_h)
            if not code_match:
                continue

            code = int(code_match.group(1))

            # Check for error indicators in body
            found_indicators = []
            for pattern, error_type, description in error_indicators:
                if resp_body and re.search(pattern, resp_body, re.I):
                    found_indicators.append({
                        "type": error_type,
                        "description": description
                    })

            if code in error_codes or found_indicators:
                key = f"ERROR|{path}|{code}"
                if tracker.is_duplicate(key):
                    continue

                # Extract error message snippet
                error_snippet = ""
                if resp_body:
                    # Try to find error message
                    error_match = re.search(r'(?:error|exception|message)["\s:]+([^"<\n]{10,200})', resp_body, re.I)
                    if error_match:
                        error_snippet = error_match.group(1).strip()

                errors.append({
                    "url": full,
                    "method": method,
                    "status_code": code,
                    "indicators": found_indicators,
                    "error_snippet": error_snippet[:200],
                    "response_length": len(resp_body) if resp_body else 0,
                    "risk": "high" if any(i["type"] in ["stack_trace", "sql_error"] for i in found_indicators) else "medium"
                })
        except:
            continue

    return errors


def extract_mass_assignment(target: str, messages: list = None) -> list:
    """Extract potential mass assignment vulnerabilities."""
    candidates, tracker = [], SurfaceTracker()
    msgs = messages if messages is not None else zap.messages(baseurl=target)

    sensitive_fields = [
        "role", "roles", "is_admin", "isAdmin", "admin", "is_staff", "isStaff",
        "is_superuser", "isSuperuser", "privilege", "privileges", "permission",
        "permissions", "access_level", "accessLevel", "user_type", "userType",
        "account_type", "accountType", "verified", "is_verified", "isVerified",
        "active", "is_active", "isActive", "enabled", "is_enabled", "isEnabled",
        "banned", "is_banned", "isBanned", "blocked", "is_blocked", "isBlocked",
        "email_verified", "emailVerified", "phone_verified", "phoneVerified",
        "credit", "credits", "balance", "points", "score", "karma",
        "created_at", "createdAt", "updated_at", "updatedAt", "deleted_at",
        "id", "user_id", "userId", "account_id", "accountId", "group_id",
    ]

    sensitive_pattern = re.compile('|'.join(re.escape(f) for f in sensitive_fields), re.I)

    for msg in msgs:
        try:
            rh = msg.get("requestHeader", "")
            rb = msg.get("requestBody", "")

            method_match = re.match(r"(\w+)\s+(\S+)", rh)
            if not method_match:
                continue

            method = method_match.group(1).upper()
            path = method_match.group(2)

            if method not in ["POST", "PUT", "PATCH"]:
                continue

            full = _full_url(path, rh, target)
            if not _in_scope(full, target):
                continue

            if not rb:
                continue

            ct_m = re.search(r"Content-Type:\s*([^\r\n;]+)", rh, re.I)
            ct = ct_m.group(1).strip() if ct_m else ""

            params = _extract_params_from_body(rb, ct)

            if not isinstance(params, dict):
                continue

            # Find sensitive fields in request
            found_sensitive = []
            for param in params.keys():
                if sensitive_pattern.search(param):
                    found_sensitive.append(param)

            if found_sensitive:
                key = f"MASS|{path}|{method}"
                if tracker.is_duplicate(key):
                    continue

                candidates.append({
                    "url": full,
                    "method": method,
                    "content_type": ct,
                    "sensitive_fields": found_sensitive,
                    "all_fields": list(params.keys()),
                    "risk": "high" if any(f in ["role", "admin", "is_admin", "permission"] for f in [s.lower() for s in found_sensitive]) else "medium"
                })
        except:
            continue

    return candidates


def extract_endpoint_methods(target: str, messages: list = None) -> list:
    """Extract HTTP methods allowed per endpoint for method tampering tests."""
    endpoints = defaultdict(lambda: {"methods": set(), "responses": {}})
    msgs = messages if messages is not None else zap.messages(baseurl=target)

    for msg in msgs:
        try:
            rh = msg.get("requestHeader", "")
            resp_h = msg.get("responseHeader", "")

            um = re.match(r"(\w+)\s+(\S+)", rh)
            if not um:
                continue

            method, path = um.group(1), um.group(2)
            full = _full_url(path, rh, target)

            if not _in_scope(full, target):
                continue

            # Normalize path (remove query string for grouping)
            base_path = urlparse(full).path

            # Get response code
            code_match = re.search(r"HTTP/\S+\s+(\d+)", resp_h)
            code = int(code_match.group(1)) if code_match else 0

            endpoints[base_path]["methods"].add(method)
            endpoints[base_path]["responses"][method] = code
            endpoints[base_path]["url"] = full.split("?")[0]

            # Check for Allow header
            allow_match = re.search(r"Allow:\s*([^\r\n]+)", resp_h, re.I)
            if allow_match:
                allowed = [m.strip() for m in allow_match.group(1).split(",")]
                endpoints[base_path]["methods"].update(allowed)
        except:
            continue

    result = []
    all_methods = ["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD", "TRACE"]

    for path, data in endpoints.items():
        seen_methods = list(data["methods"])
        missing_methods = [m for m in all_methods if m not in seen_methods]

        result.append({
            "path": path,
            "url": data.get("url", ""),
            "observed_methods": seen_methods,
            "responses": data["responses"],
            "untested_methods": missing_methods,
            "has_dangerous_methods": any(m in seen_methods for m in ["TRACE", "PUT", "DELETE"])
        })

    return result

