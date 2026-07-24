## http_probe.py — technique #1: live host + HTTP fingerprint
#
# See reconnaissance/web_application/README.md technique table row 1 and
# reconnaissance/tools.md section 4 for the tool chain (PD httpx -> httprobe -> Python).
# Always fetches the homepage itself (even when a tool is used) because the response is
# reused by tech_fingerprint/third_party/waf_detect via ctx.homepage_html — see
# context.py.

from __future__ import annotations

import re
from typing import Any, Dict

from ..._helpers import raw_set_cookie_headers
from ..context import WebReconContext

NAME = "http_probe"
# The single baseline GET to "/" — equivalent to one normal page visit, and the
# unavoidable minimum needed to determine anything about the target at all. Every other
# technique gates on ctx.profile.live (only set here), so if this were tagged False,
# --only-passive would skip it and nothing downstream could ever run — confirmed as a
# real bug before this fix (see reconnaissance/web_application/README.md's Passive vs
# Active section for the resulting "one request total" semantics of passive mode).
PASSIVE = True
DEPENDS_ON: list = []
TOOLS = ["pd_httpx", "httprobe"]

_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)


def run(ctx: WebReconContext) -> Dict[str, Any]:
    result: Dict[str, Any] = {"technique": NAME, "target": ctx.target}

    resp = ctx.get("/")
    if resp is None:
        ctx.profile.live = False
        result["live"] = False
        result["error"] = "request failed (connection error, timeout, or out of scope)"
        return result

    title_match = _TITLE_RE.search(resp.text or "")
    title = title_match.group(1).strip()[:200] if title_match else ""

    ctx.profile.live = True
    ctx.profile.status = resp.status_code
    ctx.profile.title = title
    ctx.profile.server_header = resp.headers.get("Server", "")

    ctx.homepage_html = resp.text or ""
    ctx.homepage_status = resp.status_code
    ctx.homepage_headers = dict(resp.headers)
    ctx.homepage_url = resp.url
    ctx.homepage_set_cookie_headers = raw_set_cookie_headers(resp)

    result.update({
        "live": True,
        "status": resp.status_code,
        "final_url": resp.url,
        "redirected": resp.url.rstrip("/") != ctx.target.rstrip("/"),
        "title": title,
        "server_header": ctx.profile.server_header,
        "content_type": resp.headers.get("Content-Type", ""),
        "content_length": len(resp.content),
        "headers": dict(resp.headers),
    })

    tool = ctx.registry.choose(NAME)
    if tool == "pd_httpx":
        tool_result = ctx.registry.run(
            tool, ["-u", ctx.target, "-silent", "-json", "-title", "-status-code",
                   "-web-server", "-tech-detect"],
            parse="json",
        )
        result["tool_used"] = tool
        if tool_result.ok and tool_result.parsed:
            result["tool_output"] = tool_result.parsed
    elif tool == "httprobe":
        tool_result = ctx.registry.run(tool, [], timeout=ctx.http_timeout + 5)
        result["tool_used"] = tool
        result["tool_confirmed_alive"] = tool_result.ok
    else:
        result["tool_used"] = None

    return result
