## screenshot.py — technique #17: screenshotting (added — see plan section 7)
#
# Captures a rendered screenshot of the live host for fast visual triage across many
# hosts (login pages, default install pages, exposed dashboards). Not in the original
# 16-technique README list; added because it's standard practice in professional web
# recon (gowitness/aquatone workflows) — see reconnaissance/tools.md technique 17.

from __future__ import annotations

import os
from typing import Any, Dict, Optional

from ..._config import domain_dir, log
from ..context import WebReconContext

NAME = "screenshot"
PASSIVE = False
DEPENDS_ON = ["http_probe"]
TOOLS = ["gowitness", "aquatone"]


def _screenshot_dir(ctx: WebReconContext) -> str:
    path = os.path.join(domain_dir(ctx.target, "web_application"), "screenshots")
    os.makedirs(path, exist_ok=True)
    return path


def _python_screenshot(ctx: WebReconContext, out_path: str) -> bool:
    try:
        try:
            from playwright.sync_api import sync_playwright
        except ImportError:
            from patchright.sync_api import sync_playwright
    except ImportError:
        return False

    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            page = browser.new_context(ignore_https_errors=True, viewport={"width": 1280, "height": 800}).new_page()
            page.goto(ctx.target, wait_until="networkidle", timeout=int(ctx.http_timeout * 1000) * 2)
            page.screenshot(path=out_path, full_page=False)
            browser.close()
        return os.path.isfile(out_path)
    except Exception as e:
        log.debug(f"  screenshot fallback failed: {e}")
        return False


def run(ctx: WebReconContext) -> Dict[str, Any]:
    result: Dict[str, Any] = {"technique": NAME}
    if not ctx.profile.live:
        result["skipped"] = "host not live"
        return result

    out_dir = _screenshot_dir(ctx)
    out_path = os.path.join(out_dir, f"{ctx.host}.png")

    tool = ctx.registry.choose(NAME)
    captured = False
    if tool == "gowitness":
        tr = ctx.registry.run(
            tool, ["single", "-u", ctx.target, "--screenshot-path", out_dir],
            timeout=ctx.http_timeout * 20,
        )
        captured = tr.ok and os.path.isdir(out_dir) and any(
            f.endswith(".png") for f in os.listdir(out_dir)
        )

    if not captured:
        captured = _python_screenshot(ctx, out_path)
        tool = tool if captured and tool else (None if not captured else tool)

    if captured:
        ctx.profile.screenshot_path = out_path

    result.update({
        "tool_used": tool if captured else None,
        "captured": captured,
        "screenshot_path": out_path if captured else None,
    })
    return result
