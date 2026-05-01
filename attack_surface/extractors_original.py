### extractor_originals.py

import os
import re
from urllib.parse import urlparse, urljoin, parse_qs

from bs4 import BeautifulSoup

from ._config import log
from ._zap import zap
from ._helpers import SurfaceTracker, _in_scope, _full_url, _url_type, _extract_params_from_body


def extract_forms(target: str, messages: list = None) -> list:
    """Extract HTML forms with full parameter details."""
    forms, tracker = [], SurfaceTracker()
    msgs = messages if messages is not None else zap.messages(baseurl=target)

    for msg in msgs:
        try:
            rb = msg.get("responseBody", "")
            rq = msg.get("requestHeader", "")
            rh = msg.get("responseHeader", "")

            if "text/html" not in rh.lower() or "<form" not in rb.lower():
                continue

            um = re.match(r"\w+\s+(\S+)", rq)
            if not um:
                continue

            page_url = _full_url(um.group(1), rq, target)
            if not _in_scope(page_url, target):
                continue

            soup = BeautifulSoup(rb, "html.parser")

            for idx, form in enumerate(soup.find_all("form"), 1):
                action = form.get("action", "")
                method = form.get("method", "GET").upper()
                fid, fname = form.get("id", ""), form.get("name", "")
                enctype = form.get("enctype", "application/x-www-form-urlencoded")

                params, orig, details = [], {}, []
                has_file = has_hidden = False

                for inp in form.find_all(["input", "textarea", "select"]):
                    name = inp.get("name", "")
                    itype = inp.get("type", "text").lower()

                    if itype in ("submit", "button", "image", "reset") or not name:
                        continue

                    params.append(name)
                    det = {
                        "name": name,
                        "type": itype if inp.name == "input" else inp.name,
                        "required": inp.has_attr("required")
                    }

                    if inp.name == "textarea":
                        orig[name] = inp.get_text() or ""
                    elif inp.name == "select":
                        opts = [o.get("value", o.get_text()) for o in inp.find_all("option")]
                        sel = inp.find("option", selected=True)
                        orig[name] = sel.get("value", "") if sel else opts[0] if opts else ""
                        det["options"] = opts
                    elif itype == "hidden":
                        orig[name] = inp.get("value", "")
                        has_hidden = True
                        det["hidden"] = True
                    elif itype == "file":
                        orig[name] = ""
                        has_file = True
                        det["file_upload"] = True
                    elif itype == "checkbox":
                        orig[name] = "checked" if inp.has_attr("checked") else ""
                    elif itype == "radio":
                        if inp.has_attr("checked"):
                            orig[name] = inp.get("value", "on")
                        elif name not in orig:
                            orig[name] = ""
                    else:
                        orig[name] = inp.get("value", "")

                    for a in ("maxlength", "minlength", "pattern", "min", "max", "placeholder"):
                        if inp.has_attr(a):
                            det[a] = inp[a]

                    details.append(det)

                af = urljoin(page_url, action) if action else page_url
                key = f"FORM|{af}|{method}|{','.join(sorted(params))}"

                if tracker.is_duplicate(key):
                    continue

                forms.append({
                    "source_url": page_url,
                    "form_index": idx,
                    "form_id": fid,
                    "form_name": fname,
                    "method": method,
                    "action": action,
                    "action_full": af,
                    "enctype": enctype,
                    "params": params,
                    "param_details": details,
                    "original_values": orig,
                    "has_file_upload": has_file,
                    "has_hidden_fields": has_hidden
                })
        except:
            continue

    return forms


def extract_get_params(target: str) -> list:
    """Extract URL query parameters in the normalized form-style structure."""
    result, tracker = [], SurfaceTracker()

    for url in zap.urls(baseurl=target):
        if not _in_scope(url, target):
            continue

        parsed = urlparse(url)
        if not parsed.query:
            continue

        qs = parse_qs(parsed.query, keep_blank_values=True)
        params = list(qs.keys())
        key = f"GET|{parsed.scheme}://{parsed.netloc}{parsed.path}|{','.join(sorted(params))}"

        if tracker.is_duplicate(key):
            continue

        original_values = {
            name: values[0] if len(values) == 1 else values
            for name, values in qs.items()
        }

        param_details = [
            {
                "name": name,
                "type": "text",
                "required": False,
            }
            for name in params
        ]

        result.append({
            "target_url": url,
            "method": "GET",
            "params": params,
            "param_details": param_details,
            "original_values": original_values,
        })

    return result


def extract_post_endpoints(target: str, messages: list = None) -> list:
    """Extract POST request endpoints."""
    eps, tracker = [], SurfaceTracker()
    msgs = messages if messages is not None else zap.messages(baseurl=target)

    for msg in msgs:
        try:
            rh = msg.get("requestHeader", "")
            rb = msg.get("requestBody", "")

            if not rh.startswith("POST"):
                continue

            um = re.match(r"POST\s+(\S+)", rh)
            if not um:
                continue

            full = _full_url(um.group(1), rh, target)
            if not _in_scope(full, target):
                continue

            ct_m = re.search(r"Content-Type:\s*([^\r\n;]+)", rh, re.I)
            ct = ct_m.group(1).strip() if ct_m else "unknown"

            params = _extract_params_from_body(rb, ct)
            names = sorted(params.keys()) if isinstance(params, dict) else []

            key = f"POST|{full.split('?')[0]}|{','.join(names)}"
            if tracker.is_duplicate(key):
                continue

            eps.append({
                "url": full,
                "method": "POST",
                "content_type": ct,
                "params": names,
                "sample_values": params
            })
        except:
            continue

    return eps


def extract_cookies_surface(target: str, messages: list = None) -> list:
    """Extract Set-Cookie headers."""
    cookies, seen = [], set()
    msgs = messages if messages is not None else zap.messages(baseurl=target)

    for msg in msgs:
        try:
            rh = msg.get("responseHeader", "")
            qh = msg.get("requestHeader", "")

            if not _in_scope(qh, target):
                continue

            for m in re.finditer(r"Set-Cookie:\s*(.+?)[\r\n]", rh, re.I):
                parts = m.group(1).strip().split(";")
                if "=" not in parts[0]:
                    continue

                name, val = parts[0].split("=", 1)
                name = name.strip()

                if name in seen:
                    continue
                seen.add(name)

                attrs = {}
                for pt in parts[1:]:
                    pt = pt.strip()
                    if "=" in pt:
                        k, v = pt.split("=", 1)
                        attrs[k.strip().lower()] = v.strip()
                    elif pt:
                        attrs[pt.lower()] = True

                cookies.append({
                    "name": name,
                    "sample_value": val.strip()[:120],
                    "httponly": attrs.get("httponly", False) is True,
                    "secure": attrs.get("secure", False) is True,
                    "samesite": attrs.get("samesite", "not set"),
                    "path": attrs.get("path", "/"),
                    "domain": attrs.get("domain", "")
                })
        except:
            continue

    return cookies


def extract_headers(target: str, messages: list = None) -> dict:
    """Analyze security headers."""
    SEC = ["x-frame-options", "content-security-policy", "x-content-type-options",
           "x-xss-protection", "strict-transport-security", "referrer-policy", "permissions-policy"]
    CORS = ["access-control-allow-origin", "access-control-allow-methods",
            "access-control-allow-headers", "access-control-allow-credentials"]
    INFO = ["server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version"]

    found = {}
    msgs = messages if messages is not None else zap.messages(baseurl=target)

    for msg in msgs[:500]:
        try:
            rh = msg.get("responseHeader", "")
            qh = msg.get("requestHeader", "")

            if not _in_scope(qh, target):
                continue

            for h in SEC + CORS + INFO:
                hm = re.search(rf"{h}:\s*(.+?)[\r\n]", rh, re.I)
                if hm:
                    found.setdefault(h, {"name": h, "values": set()})["values"].add(hm.group(1).strip())
        except:
            continue

    fl = [{"name": d["name"], "values": list(d["values"]),
           "category": "security" if d["name"] in SEC else "cors" if d["name"] in CORS else "info_disclosure"}
          for d in found.values()]

    return {
        "found_headers": fl,
        "missing_security_headers": [h for h in SEC if h not in found],
        "cors_configured": any(h in found for h in CORS),
        "info_disclosure": [f for f in fl if f["category"] == "info_disclosure"]
    }


def extract_api_endpoints(target: str, messages: list = None) -> list:
    """Extract API endpoints."""
    API = ["/api/", "/rest/", "/v1/", "/v2/", "/v3/", "/graphql", "/ws/", "/service/", "/services/"]
    eps, tracker = [], SurfaceTracker()
    msgs = messages if messages is not None else zap.messages(baseurl=target)

    for msg in msgs:
        try:
            rh = msg.get("requestHeader", "")
            rsp = msg.get("responseHeader", "")
            rb = msg.get("requestBody", "")

            mm = re.match(r"(\w+)\s+(\S+)", rh)
            if not mm:
                continue

            method, path = mm.group(1), mm.group(2)
            full = _full_url(path, rh, target)

            if not _in_scope(full, target):
                continue

            is_api = any(pat in path.lower() for pat in API)
            request_ct_match = re.search(r"Content-Type:\s*([^\r\n;]+)", rh, re.I)
            request_content_type = request_ct_match.group(1).strip() if request_ct_match else ""

            ct_m = re.search(r"Content-Type:\s*([^\r\n;]+)", rsp, re.I)
            rct = ct_m.group(1).strip() if ct_m else ""

            if any(t in rct.lower() for t in ("json", "xml", "soap")):
                is_api = True

            acc = re.search(r"Accept:\s*([^\r\n]+)", rh, re.I)
            if acc and any(t in acc.group(1).lower() for t in ("json", "xml")):
                is_api = True

            # Include state-changing form/API requests so endpoints like /sendFeedback
            # appear here with request metadata as well.
            if method in ("POST", "PUT", "PATCH", "DELETE") and (
                rb or any(
                    t in request_content_type.lower()
                    for t in ("json", "xml", "soap", "x-www-form-urlencoded", "multipart/form-data")
                )
            ):
                is_api = True

            if not is_api:
                continue

            base = full.split("?")[0]
            key = f"API|{base}|{method}"

            if tracker.is_duplicate(key):
                continue

            ep = {
                "url": full,
                "base_url": base,
                "method": method,
                "response_content_type": rct,
            }

            params = []
            parsed = urlparse(full)
            if parsed.query:
                params.extend(parse_qs(parsed.query, keep_blank_values=True).keys())

            if method in ("POST", "PUT", "PATCH", "DELETE"):
                ep["request_content_type"] = request_content_type
                if rb:
                    ep["request_body_sample"] = rb[:500]
                    body_params = _extract_params_from_body(rb, request_content_type)
                    if isinstance(body_params, dict):
                        params.extend(body_params.keys())

            ep["params"] = list(dict.fromkeys(params))

            eps.append(ep)
        except:
            continue

    return eps


def extract_js_files(target: str, messages: list = None) -> list:
    """Extract JavaScript files."""
    seen, js = set(), []

    for url in zap.urls(baseurl=target):
        if not _in_scope(url, target) or url in seen:
            continue
        if url.lower().endswith(".js") or ".js?" in url.lower():
            seen.add(url)
            js.append({"url": url, "filename": os.path.basename(urlparse(url).path)})

    msgs = messages if messages is not None else zap.messages(baseurl=target)

    for msg in msgs[:2000]:
        try:
            rh = msg.get("responseHeader", "")
            qh = msg.get("requestHeader", "")

            if "javascript" not in rh.lower():
                continue

            um = re.match(r"\w+\s+(\S+)", qh)
            if not um:
                continue

            full = _full_url(um.group(1), qh, target)
            if full not in seen and _in_scope(full, target):
                seen.add(full)
                js.append({"url": full, "filename": os.path.basename(urlparse(full).path)})
        except:
            continue

    return js


def extract_all_urls(target: str) -> list:
    """Extract all discovered URLs."""
    seen, out = set(), []

    for url in zap.urls(baseurl=target):
        if not _in_scope(url, target) or url in seen:
            continue
        seen.add(url)
        p = urlparse(url)
        out.append({
            "url": url,
            "path": p.path,
            "has_params": bool(p.query),
            "type": _url_type(url)
        })

    return out


def extract_zap_params(target: str) -> dict:
    """Extract ZAP's parameter database."""
    cats = {"url": [], "form": [], "cookie": [], "header": [], "other": []}

    try:
        for entry in zap.params_list():
            site = entry.get("site", "")
            if not _in_scope(site, target) and site != urlparse(target).netloc:
                continue

            for p in entry.get("params", []):
                info = {
                    "site": site,
                    "name": p.get("name", ""),
                    "type": p.get("type", ""),
                    "times_used": p.get("timesUsed", 0)
                }
                pt = p.get("type", "").lower()

                if "url" in pt or "query" in pt:
                    bucket = "url"
                elif "form" in pt or "post" in pt:
                    bucket = "form"
                elif "cookie" in pt:
                    bucket = "cookie"
                elif "header" in pt:
                    bucket = "header"
                else:
                    bucket = "other"

                cats[bucket].append(info)
    except:
        pass

    return cats


def extract_redirects(target: str, messages: list = None) -> list:
    """Extract 3xx redirects."""
    out, seen = [], set()
    msgs = messages if messages is not None else zap.messages(baseurl=target)

    for msg in msgs:
        try:
            rh = msg.get("responseHeader", "")
            qh = msg.get("requestHeader", "")

            sm = re.search(r"HTTP/\S+\s+(\d+)", rh)
            if not sm:
                continue

            code = int(sm.group(1))
            if code < 300 or code >= 400:
                continue

            um = re.match(r"\w+\s+(\S+)", qh)
            if not um:
                continue

            src = _full_url(um.group(1), qh, target)
            loc = re.search(r"Location:\s*(\S+)", rh, re.I)
            dst = loc.group(1) if loc else "unknown"

            key = f"{src}|{dst}"
            if key in seen:
                continue
            seen.add(key)

            out.append({
                "from_url": src,
                "to_url": dst,
                "status_code": code
            })
        except:
            continue

    return out