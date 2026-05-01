
### _helpers.py

import os
import re
import json
import math
import threading
from typing import Set, Dict, Any
from urllib.parse import urlparse, parse_qs


class SurfaceTracker:
    def __init__(self):
        self._seen: Set[str] = set()
        self._lock = threading.Lock()
        self._dup = 0

    def is_duplicate(self, key: str) -> bool:
        with self._lock:
            if key in self._seen:
                self._dup += 1
                return True
            self._seen.add(key)
            return False

    @property
    def duplicates_count(self) -> int:
        return self._dup


def _in_scope(url: str, target: str) -> bool:
    return urlparse(target).netloc in url


def _full_url(path: str, req_hdr: str, target: str) -> str:
    if path.startswith("http"):
        return path
    m = re.search(r"Host:\s*(\S+)", req_hdr)
    host = m.group(1) if m else urlparse(target).netloc
    return f"{urlparse(target).scheme}://{host}{path}"


def _url_type(url: str) -> str:
    ext = os.path.splitext(urlparse(url).path)[1].lower()
    m = {
        "javascript": [".js"], "stylesheet": [".css"],
        "image": [".jpg", ".jpeg", ".png", ".gif", ".svg", ".ico", ".webp"],
        "data": [".json", ".xml", ".csv"],
        "page": [".html", ".htm", ".jsp", ".asp", ".aspx", ".php", ".do", ".action"],
        "font": [".woff", ".woff2", ".ttf", ".eot"],
    }
    for cat, exts in m.items():
        if ext in exts:
            return cat
    return "page" if not ext else "other"


def _extract_params_from_body(body: str, content_type: str) -> Dict[str, Any]:
    """Extract parameters from request body based on content type."""
    params = {}
    if not body:
        return params

    if "x-www-form-urlencoded" in content_type:
        params = {k: v[0] if len(v) == 1 else v for k, v in parse_qs(body).items()}
    elif "json" in content_type:
        try:
            params = json.loads(body)
        except:
            params = {"_raw": body[:500]}
    elif "multipart" in content_type:
        params = {n: "" for n in re.findall(r'name="([^"]+)"', body)}
    elif "xml" in content_type:
        params = {"_xml": body[:500]}
    elif body:
        params = {"_raw": body[:500]}

    return params


def _is_numeric_id(value: str) -> bool:
    """Check if value looks like a numeric ID."""
    if not value:
        return False
    clean = value.strip()
    if clean.isdigit():
        return True
    if re.match(r'^[0-9a-fA-F]{8,}$', clean):  # Hex ID
        return True
    if re.match(r'^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$', clean):  # UUID
        return True
    return False


def _calculate_entropy(s: str) -> float:
    """Calculate Shannon entropy of a string."""
    if not s:
        return 0.0
    prob = [float(s.count(c)) / len(s) for c in dict.fromkeys(list(s))]
    return -sum([p * (p and (1 / p) and __import__('math').log2(p)) for p in prob if p > 0])