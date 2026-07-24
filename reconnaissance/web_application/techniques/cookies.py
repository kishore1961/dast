## cookies.py — technique #9: cookie / session enumeration
#
# No dedicated tool needed (see reconnaissance/tools.md technique 9) — this parses
# Set-Cookie headers captured by http_probe's first request (ctx.homepage_set_cookie_headers),
# rather than issuing a fresh request. That matters: a second request through the same
# session often won't get Set-Cookie again once the server sees a valid session cookie
# coming back (confirmed against testfire.net — re-requesting here silently returned
# zero cookies even though the homepage clearly sets JSESSIONID). Attribute-parsing
# logic mirrors attack_surface/extractors_original.py::extract_cookies_surface's shape
# (name/sample_value/httponly/secure/samesite/path).

from __future__ import annotations

from typing import Any, Dict, List

from ...models import Finding
from ..context import WebReconContext

NAME = "cookies"
PASSIVE = True  # reuses http_probe's captured headers, sends no request of its own
DEPENDS_ON = ["http_probe"]
TOOLS: list = []


def _parse_cookie(raw_value: str) -> Dict[str, Any]:
    parts = raw_value.strip().split(";")
    if "=" not in parts[0]:
        return {}
    name, val = parts[0].split("=", 1)
    attrs: Dict[str, Any] = {}
    for part in parts[1:]:
        part = part.strip()
        if "=" in part:
            k, v = part.split("=", 1)
            attrs[k.strip().lower()] = v.strip()
        elif part:
            attrs[part.lower()] = True
    return {
        "name": name.strip(),
        "sample_value": val.strip()[:120],
        "httponly": attrs.get("httponly", False) is True,
        "secure": attrs.get("secure", False) is True,
        "samesite": attrs.get("samesite", "not set"),
        "path": attrs.get("path", "/"),
        "domain": attrs.get("domain", ""),
    }


def run(ctx: WebReconContext) -> Dict[str, Any]:
    result: Dict[str, Any] = {"technique": NAME}
    if not ctx.profile.live:
        result["skipped"] = "host not live"
        return result

    cookies: List[Dict[str, Any]] = []
    for raw in ctx.homepage_set_cookie_headers:
        parsed = _parse_cookie(raw)
        if parsed:
            cookies.append(parsed)

    for cookie in cookies:
        issues = []
        if not cookie["secure"]:
            issues.append("missing Secure flag")
        if not cookie["httponly"]:
            issues.append("missing HttpOnly flag")
        if cookie["samesite"] == "not set":
            issues.append("SameSite not set")
        if issues:
            ctx.add_finding(Finding(
                technique=NAME, title=f"Cookie '{cookie['name']}' {', '.join(issues)}",
                severity="low", url=ctx.homepage_url, evidence=str(cookie),
            ))

    ctx.profile.cookies = cookies
    result.update({"cookies": cookies, "cookie_count": len(cookies)})
    return result
