## attack_surface.py

import asyncio
import os
import re
import json
import time
import threading
import logging
from pathlib import Path
from urllib.parse import urljoin, urlparse, parse_qs
from typing import List, Dict, Set, Optional, Union
from collections import deque

import requests
from bs4 import BeautifulSoup
from dotenv import load_dotenv

# ── Browser imports ──────────────────────────────────────────────
try:
    from patchright.async_api import async_playwright as async_pw
    BROWSER_ENGINE = "patchright"
except ImportError:
    from playwright.async_api import async_playwright as async_pw
    BROWSER_ENGINE = "playwright"

try:
    from playwright.sync_api import sync_playwright
except ImportError:
    from patchright.sync_api import sync_playwright

load_dotenv(override=True)

# ═════════════════════════════════════════════════════════════════
# CONFIGURATION
# ═════════════════════════════════════════════════════════════════

ZAP_API_KEY              = os.getenv("ZAP_API_KEY", "changeme")
ZAP_BASE_URL             = os.getenv("ZAP_URL", "http://127.0.0.1:8080")
TARGET_URL               = os.getenv("TARGET_URL", "http://testfire.net/")
SPIDER_MAX_DURATION      = int(os.getenv("SPIDER_MAX_DURATION", "5"))
AJAX_SPIDER_MAX_DURATION = int(os.getenv("AJAX_SPIDER_MAX_DURATION", "3"))
SKIP_BYPASS              = os.getenv("SKIP_BYPASS", "false").lower() == "true"
COOKIE_REFRESH_INTERVAL  = int(os.getenv("COOKIE_REFRESH_INTERVAL", "120"))
BYPASS_MAX_PAGES         = int(os.getenv("BYPASS_MAX_PAGES", "50"))
MAX_ZAP_MESSAGES         = int(os.getenv("MAX_ZAP_MESSAGES", "3000"))
MESSAGE_BATCH_SIZE       = int(os.getenv("MESSAGE_BATCH_SIZE", "300"))
CLEAR_ZAP_SESSION        = os.getenv("CLEAR_ZAP_SESSION", "false").lower() == "true"

# ── Output: same directory as this script file ──────────────────
_SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
_URL_NAME = re.sub(r"[^\w\-.]", "_", urlparse(TARGET_URL).netloc) or "target"
_OUTPUT_DIR = os.path.join(_SCRIPT_DIR, "Output", _URL_NAME)
os.makedirs(_OUTPUT_DIR, exist_ok=True)
SURFACES_CACHE_FILE = os.path.join(_OUTPUT_DIR, "attack_surface.json")

REPLACER_RULE_DESC = "WAF_Bypass_Cookies"
CHALLENGE_MARKERS = [
    "checking your browser", "just a moment",
    "verify you are human", "verifying you are human",
    "challenge-running", "cf-spinner", "ddos protection",
    "please wait", "security check",
]

# WAFs that check TLS fingerprint — cookie injection won't work
TLS_CHECKING_WAFS = {
    "cloudflare", "akamai", "datadome", "perimeterx",
}

# WAFs where cookie injection works fine
COOKIE_ONLY_WAFS = {
    "imperva", "f5_shape", "sucuri", "wordfence",
    "reblaze", "ddos_guard", "aws_waf",
}

WAF_COOKIE_MAP = {
    "cf_clearance": "cloudflare", "__cf_bm": "cloudflare",
    "_cf_bm": "cloudflare",
    "incap_ses": "imperva", "visid_incap": "imperva",
    "reese84": "f5_shape",
    "_abck": "akamai", "ak_bmsc": "akamai", "bm_sv": "akamai",
    "datadome": "datadome",
    "_px": "perimeterx", "_pxhd": "perimeterx",
    "sucuri": "sucuri", "wfvt_": "wordfence",
    "rbzid": "reblaze", "__ddg": "ddos_guard",
    "aws-waf-token": "aws_waf",
}

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)
log = logging.getLogger("surface_extractor")


# ═════════════════════════════════════════════════════════════════
# ATTACK SURFACE STORAGE (Module-level with Persistent Cache)
# ═════════════════════════════════════════════════════════════════

_surfaces: Dict[str, Union[list, dict]] = {}
_cache_loaded: bool = False


def _load_surfaces_cache():
    """Load surfaces from disk cache."""
    global _surfaces, _cache_loaded

    if _cache_loaded:
        return

    if os.path.exists(SURFACES_CACHE_FILE):
        try:
            with open(SURFACES_CACHE_FILE, 'r') as f:
                _surfaces = json.load(f)
            _cache_loaded = True
            log.info(f"  📦 Loaded surfaces from cache: {SURFACES_CACHE_FILE}")
            log.info(f"     Available surfaces: {', '.join(_surfaces.keys())}")
        except Exception as e:
            log.warning(f"  ⚠ Could not load cache: {e}")
    else:
        log.warning(f"  ⚠ No cache file found at {SURFACES_CACHE_FILE}")
        log.warning(f"  ⚠ Run extract_all_attack_surfaces() first to populate cache.")


def _save_surfaces_cache():
    """Save surfaces to disk cache (attack_surface.json beside this script)."""
    try:
        with open(SURFACES_CACHE_FILE, 'w') as f:
            json.dump(_surfaces, f, indent=2, default=str)
        log.info(f"  💾 Saved: {SURFACES_CACHE_FILE}")

        size_mb = os.path.getsize(SURFACES_CACHE_FILE) / (1024 * 1024)
        log.info(f"     Size: {size_mb:.2f} MB")
    except Exception as e:
        log.warning(f"  ⚠ Could not save cache: {e}")


def get_attack_surface(name: str) -> Union[list, dict]:
    """
    Get a specific attack surface array by name.

    Automatically loads from cache if available.
    If cache doesn't exist, run extract_all_attack_surfaces() first.

    Args:
        name: One of:
            - "forms"           : HTML forms with params
            - "get_parameters"  : URL query parameters
            - "post_endpoints"  : POST request endpoints
            - "cookies"         : Set-Cookie headers
            - "headers"         : Security headers analysis (returns dict)
            - "api_endpoints"   : API endpoints (/api/, /rest/, etc.)
            - "javascript_files": .js files
            - "urls"            : All discovered URLs
            - "zap_parameters"  : ZAP's param database (returns dict)
            - "redirects"       : 3xx redirects
            - "file_uploads"    : Forms with file upload
            - "hidden_fields"   : Forms with hidden fields

    Returns:
        list or dict depending on surface type.
        Returns empty list [] if name not found or cache not available.

    Example:
        from surface_extractor import get_attack_surface

        forms = get_attack_surface("forms")
        for form in forms:
            print(form["action_full"], form["params"])
    """
    global _cache_loaded

    if not _cache_loaded:
        _load_surfaces_cache()

    result = _surfaces.get(name, [])

    if not result:
        log.warning(f"  ⚠ Surface '{name}' not found in cache or is empty.")
        log.warning(f"     Available: {', '.join(_surfaces.keys())}")

    return result


def list_available_surfaces() -> List[str]:
    """Get list of available surface names in cache."""
    global _cache_loaded

    if not _cache_loaded:
        _load_surfaces_cache()

    return list(_surfaces.keys())


def clear_surfaces_cache():
    """Clear the surfaces cache file from disk."""
    global _surfaces, _cache_loaded

    if os.path.exists(SURFACES_CACHE_FILE):
        try:
            os.remove(SURFACES_CACHE_FILE)
            log.info(f"  🗑️  Cleared cache: {SURFACES_CACHE_FILE}")
            _surfaces = {}
            _cache_loaded = False
        except Exception as e:
            log.error(f"  ❌ Could not clear cache: {e}")
    else:
        log.info(f"  ℹ️  No cache file to clear")


# ═════════════════════════════════════════════════════════════════
# ZAP API (DIRECT — no proxy routing)
# ═════════════════════════════════════════════════════════════════

class ZapAPI:
    """Direct REST API calls to ZAP with retry logic."""

    def __init__(self, base_url: str, api_key: str):
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self._session = requests.Session()
        self._session.proxies = {"http": None, "https": None}
        self._session.verify = False
        self._messages_cache: list = []
        self._messages_cache_target: str = ""

    def _call(
        self, endpoint: str, params: dict = None,
        retries: int = 3, timeout: int = 120,
    ) -> dict:
        params = params or {}
        params["apikey"] = self.api_key
        url = f"{self.base_url}/JSON/{endpoint}/"

        for attempt in range(retries):
            try:
                resp = self._session.get(
                    url, params=params, timeout=timeout
                )
                resp.raise_for_status()
                return resp.json()
            except (
                requests.exceptions.ConnectionError,
                requests.exceptions.Timeout,
                requests.exceptions.ProxyError,
                requests.exceptions.ReadTimeout,
            ) as e:
                if attempt < retries - 1:
                    wait = (attempt + 1) * 5
                    log.warning(
                        f"  ⚠ ZAP retry {attempt+1}/{retries} "
                        f"({endpoint}): {type(e).__name__}"
                    )
                    time.sleep(wait)
                else:
                    log.error(f"  ❌ ZAP API failed: {endpoint}")
                    raise
        return {}

    def version(self) -> str:
        return self._call("core/view/version", timeout=30).get("version", "?")

    def is_alive(self) -> bool:
        try:
            self.version()
            return True
        except Exception:
            return False

    def clear_session(self) -> bool:
        try:
            log.info("  🗑️  Clearing ZAP session...")
            self._call("core/action/newSession", {"name": "", "overwrite": "true"}, timeout=60)
            self._messages_cache = []
            self._messages_cache_target = ""
            log.info("  ✅ ZAP session cleared")
            return True
        except Exception as exc:
            log.warning(f"  ⚠ Could not clear session: {exc}")
            return False

    def messages(self, baseurl: str = "", limit: int = None, use_cache: bool = True) -> list:
        if limit is None:
            limit = MAX_ZAP_MESSAGES

        if use_cache and self._messages_cache and self._messages_cache_target == baseurl:
            log.info(f"       📦 Using cached messages ({len(self._messages_cache)})")
            return self._messages_cache[:limit]

        all_messages = []
        start = 0
        batch_size = MESSAGE_BATCH_SIZE
        consecutive_failures = 0
        max_consecutive_failures = 3

        log.info(f"       📥 Fetching messages (limit={limit}, batch={batch_size})...")

        while len(all_messages) < limit:
            p = {"start": str(start), "count": str(batch_size)}
            if baseurl:
                p["baseurl"] = baseurl

            try:
                batch = self._call(
                    "core/view/messages", p,
                    timeout=45, retries=2
                ).get("messages", [])
                consecutive_failures = 0
            except Exception as e:
                consecutive_failures += 1
                log.warning(f"       ⚠ Batch at {start} failed ({consecutive_failures}/{max_consecutive_failures}): {e}")
                if consecutive_failures >= max_consecutive_failures:
                    log.warning(f"       ⚠ Too many failures, returning {len(all_messages)} messages")
                    break
                if all_messages:
                    batch_size = max(50, batch_size // 2)
                    log.info(f"       ↓ Reducing batch size to {batch_size}")
                    continue
                else:
                    batch_size = 50
                    continue

            if not batch:
                break

            all_messages.extend(batch)
            start += len(batch)

            if len(all_messages) % 500 == 0:
                log.info(f"       … {len(all_messages)} messages")

            if len(batch) < batch_size:
                break

        log.info(f"       ✓ {len(all_messages)} messages retrieved")

        self._messages_cache = all_messages
        self._messages_cache_target = baseurl

        return all_messages[:limit]

    def urls(self, baseurl: str = "") -> list:
        p = {"baseurl": baseurl} if baseurl else {}
        try:
            return self._call("core/view/urls", p, timeout=60).get("urls", [])
        except Exception:
            if baseurl:
                try:
                    return self._call("core/view/urls", timeout=60).get("urls", [])
                except Exception:
                    pass
            return []

    def access_url(self, url: str) -> dict:
        return self._call(
            "core/action/accessUrl",
            {"url": url, "followRedirects": "true"},
            timeout=30
        )

    def set_user_agent(self, ua: str) -> dict:
        return self._call(
            "core/action/setOptionDefaultUserAgent",
            {"String": ua}, timeout=15
        )

    def spider_scan(self, url: str, **kw) -> str:
        p = {"url": url}
        p.update(kw)
        return self._call("spider/action/scan", p, timeout=30).get("scan", "0")

    def spider_status(self, sid: str) -> int:
        return int(self._call("spider/view/status", {"scanId": sid}, timeout=15).get("status", "0"))

    def spider_stop(self, sid: str):
        self._call("spider/action/stop", {"scanId": sid}, timeout=15)

    def spider_results(self, sid: str) -> list:
        return self._call("spider/view/results", {"scanId": sid}, timeout=60).get("results", [])

    def ajax_scan(self, url: str):
        self._call("ajaxSpider/action/scan", {"url": url}, timeout=30)

    def ajax_status(self) -> str:
        return self._call("ajaxSpider/view/status", timeout=15).get("status", "stopped")

    def ajax_count(self) -> int:
        return int(self._call("ajaxSpider/view/numberOfResults", timeout=15).get("numberOfResults", "0"))

    def ajax_set_duration(self, mins: str):
        self._call("ajaxSpider/action/setOptionMaxDuration", {"Integer": mins}, timeout=15)

    def pscan_remaining(self) -> int:
        return int(self._call("pscan/view/recordsToScan", timeout=15).get("recordsToScan", "0"))

    def replacer_add(self, desc: str, matchstring: str, replacement: str):
        self._call(
            "replacer/action/addRule",
            {
                "description": desc, "enabled": "true",
                "matchType": "REQ_HEADER", "matchRegex": "false",
                "matchString": matchstring, "replacement": replacement,
            },
            timeout=15
        )

    def replacer_remove(self, desc: str):
        try:
            self._call("replacer/action/removeRule", {"description": desc}, timeout=15)
        except Exception:
            pass

    def params_list(self) -> list:
        try:
            return self._call("params/view/params", timeout=60).get("Parameters", [])
        except Exception:
            return []

    def invalidate_cache(self):
        self._messages_cache = []
        self._messages_cache_target = ""


zap = ZapAPI(ZAP_BASE_URL, ZAP_API_KEY)


# ═════════════════════════════════════════════════════════════════
# HELPERS
# ═════════════════════════════════════════════════════════════════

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
        with self._lock:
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
        "image": [".jpg",".jpeg",".png",".gif",".svg",".ico",".webp"],
        "data": [".json",".xml",".csv"],
        "page": [".html",".htm",".jsp",".asp",".aspx",".php",".do",".action"],
        "font": [".woff",".woff2",".ttf",".eot"],
    }
    for cat, exts in m.items():
        if ext in exts:
            return cat
    return "page" if not ext else "other"


# ═════════════════════════════════════════════════════════════════
# PERSISTENT BYPASS SESSION
# ═════════════════════════════════════════════════════════════════

class BypassSession:
    """
    Persistent patchright browser.
    Stays alive throughout pipeline.
    Detects WAF type and recommends bypass mode.
    """

    def __init__(self, target: str, refresh_interval: int = 120):
        self.target = target
        self.refresh_interval = refresh_interval

        self._playwright = None
        self._browser = None
        self._context = None
        self._page = None

        self._cookies: list = []
        self._user_agent: str = ""
        self._cookie_header: str = ""
        self._waf_detected: bool = False
        self._waf_type: str = "none"
        self._bypass_mode: str = "none"
        self._alive: bool = False
        self._started_at: float = 0
        self._refresh_count: int = 0
        self._pages_browsed: int = 0

        self._keepalive_task: Optional[asyncio.Task] = None
        self._stop_event = asyncio.Event()
        self._lock = asyncio.Lock()

    async def start(self) -> bool:
        log.info("═" * 60)
        log.info("  PHASE 1 — WAF DETECTION + COOKIE HARVEST")
        log.info("═" * 60)
        log.info(f"  Engine  : {BROWSER_ENGINE}")
        log.info(f"  Target  : {self.target}")

        try:
            self._playwright = await async_pw().start()
            self._browser = await self._playwright.chromium.launch(headless=True)
            self._context = await self._browser.new_context(
                user_agent=(
                    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                    "AppleWebKit/537.36 (KHTML, like Gecko) "
                    "Chrome/131.0.0.0 Safari/537.36"
                ),
                viewport={"width": 1920, "height": 1080},
                ignore_https_errors=True,
            )
            self._page = await self._context.new_page()

            log.info(f"\n  🌐 Opening: {self.target}")

            await self._page.goto(
                self.target, wait_until="domcontentloaded", timeout=30000,
            )

            challenge_seen = False
            for attempt in range(15):
                await asyncio.sleep(3)
                content = (await self._page.content()).lower()
                if any(m in content for m in CHALLENGE_MARKERS):
                    challenge_seen = True
                    log.info(f"  ⏳ Challenge active ({attempt+1}/15)")
                else:
                    s = " (after challenge ✓)" if challenge_seen else ""
                    log.info(f"  ✅ Page loaded{s}")
                    break

            self._waf_detected = challenge_seen
            await self._browse_initial_pages()
            await self._refresh_cookies()

            self._alive = True
            self._started_at = time.time()

            if self._waf_type in TLS_CHECKING_WAFS:
                self._bypass_mode = "tls_proxy"
                log.info(f"\n  🛡️  WAF: {self._waf_type} (TLS-checking)")
                log.info("  → MODE A: Patchright crawl THROUGH ZAP proxy")
                log.info("  → ZAP spiders will be SKIPPED")
            elif self._waf_type in COOKIE_ONLY_WAFS:
                self._bypass_mode = "cookie_inject"
                log.info(f"\n  🛡️  WAF: {self._waf_type} (cookie-based)")
                log.info("  → MODE B: Cookie injection into ZAP")
            elif self._waf_detected:
                self._bypass_mode = "tls_proxy"
                log.info(f"\n  🛡️  WAF: unknown (challenge detected)")
                log.info("  → MODE A: Patchright crawl (safer default)")
            else:
                self._bypass_mode = "none"
                log.info(f"\n  ✅ No WAF detected")
                log.info("  → MODE C: Normal ZAP spiders")

            self._log_cookies("Initial capture")
            log.info(f"\n  🟢 Browser ALIVE | Mode: {self._bypass_mode}")

            return True

        except Exception as exc:
            log.error(f"  ❌ Session start failed: {exc}")
            await self.stop()
            return False

    async def _browse_initial_pages(self):
        try:
            links = await self._page.eval_on_selector_all(
                "a[href]", "els => els.map(e => e.href)"
            )
        except Exception:
            links = []

        domain = urlparse(self.target).netloc
        crawlable = [
            l for l in links
            if domain in l and not l.startswith(("javascript:", "mailto:", "#"))
        ][:8]

        self._pages_browsed = 1
        for link in crawlable:
            try:
                await self._page.goto(link, wait_until="domcontentloaded", timeout=10000)
                await asyncio.sleep(1)
                self._pages_browsed += 1
            except Exception:
                pass

        try:
            await self._page.goto(self.target, wait_until="domcontentloaded", timeout=10000)
        except Exception:
            pass

    async def _refresh_cookies(self):
        async with self._lock:
            self._cookies = await self._context.cookies()
            self._user_agent = await self._page.evaluate("navigator.userAgent")
            self._cookie_header = "; ".join(
                f"{c['name']}={c['value']}" for c in self._cookies
            )
            for c in self._cookies:
                cn = c["name"].lower()
                for marker, waf_name in WAF_COOKIE_MAP.items():
                    if marker in cn:
                        self._waf_detected = True
                        self._waf_type = waf_name
                        break

    def _log_cookies(self, label: str):
        log.info(f"\n  🍪 {label} — {len(self._cookies)} cookies:")
        for c in self._cookies:
            is_waf = any(m in c["name"].lower() for m in WAF_COOKIE_MAP)
            tag = " 🛡️" if is_waf else ""
            exp = ""
            if c.get("expires", -1) > 0:
                remaining = c["expires"] - time.time()
                exp = f" ({remaining:.0f}s left)" if remaining > 0 else " (EXPIRED ⚠️)"
            log.info(f"     • {c['name'][:35]:35s} = {c['value'][:30]}{tag}{exp}")

    async def start_keepalive(self):
        if self._keepalive_task is not None:
            return
        self._stop_event.clear()
        self._keepalive_task = asyncio.create_task(self._keepalive_loop())
        log.info(f"  🔄 Keep-alive started (every {self.refresh_interval}s)")

    async def _keepalive_loop(self):
        while not self._stop_event.is_set():
            try:
                await asyncio.wait_for(self._stop_event.wait(), timeout=self.refresh_interval)
                break
            except asyncio.TimeoutError:
                pass

            if not self._alive:
                break

            self._refresh_count += 1
            elapsed = time.time() - self._started_at
            log.info(f"\n  🔄 Refresh #{self._refresh_count} (session: {elapsed:.0f}s)")

            try:
                await self._page.goto(self.target, wait_until="domcontentloaded", timeout=15000)
                await asyncio.sleep(2)

                content = (await self._page.content()).lower()
                if any(m in content for m in CHALLENGE_MARKERS):
                    log.warning("  ⚠ Challenge re-appeared!")
                    for _ in range(10):
                        await asyncio.sleep(3)
                        content = (await self._page.content()).lower()
                        if not any(m in content for m in CHALLENGE_MARKERS):
                            log.info("  ✅ Challenge resolved")
                            break

                old = self._cookie_header
                await self._refresh_cookies()

                changed = old != self._cookie_header
                if changed:
                    log.info("  🔀 Cookies CHANGED → updating ZAP")
                    if self._bypass_mode == "cookie_inject":
                        _update_zap_replacer(self._cookie_header, self._user_agent)
                else:
                    log.info("  ✅ Cookies unchanged")

            except Exception as exc:
                log.warning(f"  ⚠ Keep-alive error: {exc}")

    async def stop_keepalive(self):
        if self._keepalive_task:
            self._stop_event.set()
            try:
                await asyncio.wait_for(self._keepalive_task, timeout=10)
            except (asyncio.TimeoutError, asyncio.CancelledError):
                self._keepalive_task.cancel()
            self._keepalive_task = None
            log.info("  🔄 Keep-alive stopped")

    @property
    def bypass_mode(self) -> str:
        return self._bypass_mode

    @property
    def alive(self) -> bool:
        return self._alive

    @property
    def waf_detected(self) -> bool:
        return self._waf_detected

    @property
    def waf_type(self) -> str:
        return self._waf_type

    @property
    def cookie_header(self) -> str:
        return self._cookie_header

    @property
    def user_agent(self) -> str:
        return self._user_agent

    def get_harvest_info(self) -> dict:
        return {
            "cookies": self._cookies,
            "user_agent": self._user_agent,
            "cookie_header": self._cookie_header,
            "success": self._alive,
            "waf_detected": self._waf_detected,
            "waf_type": self._waf_type,
            "bypass_mode": self._bypass_mode,
            "pages_browsed": self._pages_browsed,
            "session_age": time.time() - self._started_at if self._alive else 0,
            "refresh_count": self._refresh_count,
        }

    async def stop(self):
        log.info(f"\n  🔴 Closing browser …")
        await self.stop_keepalive()
        self._alive = False
        duration = time.time() - self._started_at if self._started_at else 0

        for obj in [self._page, self._context, self._browser]:
            if obj:
                try:
                    await obj.close()
                except Exception:
                    pass
        if self._playwright:
            try:
                await self._playwright.stop()
            except Exception:
                pass

        log.info(f"  🔴 Browser closed ({duration:.0f}s, {self._refresh_count} refreshes)")


# ═════════════════════════════════════════════════════════════════
# MODE A — PATCHRIGHT DEEP CRAWL THROUGH ZAP PROXY
# ═════════════════════════════════════════════════════════════════

class BypassCrawler:
    def __init__(self, target: str, zap_proxy: str, session: BypassSession, max_pages: int = 50):
        self.target = target
        self.zap_proxy = zap_proxy
        self.session = session
        self.max_pages = max_pages
        self.visited: Set[str] = set()
        self.queue: deque = deque()
        self.domain = urlparse(target).netloc

    def _crawlable(self, url: str) -> bool:
        parsed = urlparse(url)
        if parsed.netloc != self.domain:
            return False
        if url in self.visited:
            return False
        skip = {
            ".jpg",".jpeg",".png",".gif",".svg",".ico",
            ".css",".woff",".woff2",".ttf",".eot",
            ".pdf",".zip",".mp4",".mp3",".webp",
        }
        ext = os.path.splitext(parsed.path)[1].lower()
        if ext in skip:
            return False
        return parsed.scheme in ("http", "https")

    def _normalize(self, url: str) -> str:
        parsed = urlparse(url)
        base = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
        if parsed.query:
            base += f"?{parsed.query}"
        return base

    async def crawl(self) -> dict:
        log.info(f"\n{'─'*60}")
        log.info("  MODE A: Patchright deep crawl → ZAP proxy")
        log.info(f"  Max pages : {self.max_pages}")
        log.info(f"  Proxy     : {self.zap_proxy}")
        log.info(f"  Msg limit : {MAX_ZAP_MESSAGES}")
        log.info(f"{'─'*60}")

        self.queue.append(self.target)
        pages = 0
        links = 0
        errors = []

        async with async_pw() as p:
            browser = await p.chromium.launch(
                headless=True, proxy={"server": self.zap_proxy},
            )
            context = await browser.new_context(
                ignore_https_errors=True,
                user_agent=self.session.user_agent,
                viewport={"width": 1920, "height": 1080},
            )

            if self.session._cookies:
                cookie_list = []
                for c in self.session._cookies:
                    cookie = {
                        "name": c["name"], "value": c["value"],
                        "domain": c.get("domain", self.domain),
                        "path": c.get("path", "/"),
                    }
                    if c.get("expires", -1) > 0:
                        cookie["expires"] = c["expires"]
                    if c.get("httpOnly"):
                        cookie["httpOnly"] = True
                    if c.get("secure"):
                        cookie["secure"] = True
                    if c.get("sameSite"):
                        ss = c["sameSite"]
                        if ss in ("Strict", "Lax", "None"):
                            cookie["sameSite"] = ss
                    cookie_list.append(cookie)

                try:
                    await context.add_cookies(cookie_list)
                    log.info(f"  🍪 Transferred {len(cookie_list)} cookies to proxy context")
                except Exception as exc:
                    log.warning(f"  ⚠ Cookie transfer: {exc}")

            while self.queue and pages < self.max_pages:
                url = self.queue.popleft()
                url = self._normalize(url)

                if url in self.visited or not self._crawlable(url):
                    continue

                self.visited.add(url)
                pages += 1

                log.info(f"  [{pages}/{self.max_pages}] Q={len(self.queue):3d}  {url}")

                page = await context.new_page()
                try:
                    await page.goto(url, wait_until="networkidle", timeout=30000)
                    await asyncio.sleep(2)

                    content = (await page.content()).lower()
                    if any(m in content for m in CHALLENGE_MARKERS):
                        log.info("    ⏳ Challenge — waiting 8s")
                        await asyncio.sleep(8)

                    hrefs = await page.eval_on_selector_all(
                        "a[href]", "els => els.map(e => e.href)"
                    )
                    for href in hrefs:
                        full = self._normalize(urljoin(url, href))
                        if self._crawlable(full) and full not in self.visited:
                            self.queue.append(full)
                            links += 1

                    for sel in [
                        "button:not([type=submit])", "[role=tab]",
                        "[role=button]", ".nav-link",
                    ]:
                        try:
                            els = await page.query_selector_all(sel)
                            for el in els[:3]:
                                try:
                                    await el.click(timeout=2000)
                                    await asyncio.sleep(0.5)
                                except Exception:
                                    pass
                        except Exception:
                            pass

                    for frame in page.frames:
                        try:
                            fhrefs = await frame.eval_on_selector_all(
                                "a[href]", "els => els.map(e => e.href)",
                            )
                            for href in fhrefs:
                                full = self._normalize(urljoin(url, href))
                                if self._crawlable(full) and full not in self.visited:
                                    self.queue.append(full)
                                    links += 1
                        except Exception:
                            pass

                except Exception as exc:
                    log.warning(f"    ❌ {exc}")
                    errors.append({"url": url, "error": str(exc)})
                finally:
                    await page.close()

            await browser.close()

        stats = {
            "pages_crawled": pages, "links_found": links,
            "errors": len(errors), "method": "tls_proxy_crawl",
        }

        log.info(f"\n  ✅ Bypass crawl complete")
        log.info(f"     Pages: {pages} | Links: {links} | Errors: {len(errors)}")

        return stats


# ═════════════════════════════════════════════════════════════════
# MODE B — COOKIE INJECTION INTO ZAP
# ═════════════════════════════════════════════════════════════════

def _update_zap_replacer(cookie_header: str, user_agent: str):
    zap.replacer_remove(REPLACER_RULE_DESC)
    try:
        zap.replacer_add(REPLACER_RULE_DESC, "Cookie", cookie_header)
    except Exception as exc:
        log.error(f"  ❌ Replacer: {exc}")


def inject_cookies_into_zap(session: BypassSession, target: str) -> bool:
    log.info("\n" + "═" * 60)
    log.info("  MODE B: INJECT COOKIES INTO ZAP")
    log.info("═" * 60)

    if not session.alive:
        return False

    try:
        zap.set_user_agent(session.user_agent)
        log.info(f"  ✅ UA set")
    except Exception as exc:
        log.warning(f"  ⚠ UA: {exc}")

    _update_zap_replacer(session.cookie_header, session.user_agent)
    log.info(f"  ✅ Replacer: {session.cookie_header[:60]}…")

    try:
        zap.access_url(target)
        time.sleep(3)
        log.info(f"  ✅ Seeded")
    except Exception as exc:
        log.warning(f"  ⚠ Seed: {exc}")

    return True


def verify_zap_access(target: str) -> bool:
    log.info("\n" + "─" * 60)
    log.info("  VERIFY — ZAP access")
    log.info("─" * 60)

    try:
        zap.access_url(target)
        time.sleep(4)

        msgs = zap.messages(baseurl=target, limit=100, use_cache=False)
        if not msgs:
            log.warning("  ⚠ No messages captured")
            return False

        last = msgs[-1] if msgs else {}
        resp_hdr = last.get("responseHeader", "")
        resp_body = last.get("responseBody", "")

        sm = re.search(r"HTTP/\S+\s+(\d+)", resp_hdr)
        if sm:
            code = int(sm.group(1))
            if code in (403, 503, 429, 406):
                log.warning(f"  ❌ HTTP {code} — blocked!")
                return False
            log.info(f"  HTTP {code}")

        for marker in CHALLENGE_MARKERS:
            if marker in resp_body.lower():
                log.warning(f"  ❌ Challenge in response: '{marker}'")
                return False

        log.info(f"  Response: {len(resp_body)} bytes")
        log.info("  ✅ Verified!")
        return True

    except Exception as exc:
        log.warning(f"  ⚠ {exc}")
        return False


# ═════════════════════════════════════════════════════════════════
# MODE C — NORMAL ZAP DISCOVERY (no WAF)
# ═════════════════════════════════════════════════════════════════

def browse_through_zap(target: str, urls: List[str] | None = None):
    log.info(f"\n{'─'*60}")
    log.info("  Playwright → ZAP proxy")
    log.info(f"{'─'*60}")
    pages = list(dict.fromkeys([target] + (urls or [])))
    ok = 0
    for i, url in enumerate(pages, 1):
        try:
            log.info(f"  [{i}/{len(pages)}] {url}")
            with sync_playwright() as p:
                br = p.chromium.launch(headless=True, proxy={"server": ZAP_BASE_URL})
                ctx = br.new_context(ignore_https_errors=True)
                pg = ctx.new_page()
                pg.goto(url, wait_until="networkidle", timeout=30000)
                time.sleep(2)
                for link in pg.query_selector_all("a[href]")[:15]:
                    try:
                        href = link.get_attribute("href") or ""
                        if href.startswith(("javascript:", "mailto:", "#")):
                            continue
                        link.click(timeout=2500)
                        time.sleep(0.4)
                        pg.go_back(timeout=3000)
                        time.sleep(0.3)
                    except Exception:
                        pass
                pg.close()
                br.close()
                ok += 1
        except Exception as exc:
            log.warning(f"    ❌ {exc}")
    log.info(f"  ✅ {ok}/{len(pages)}")


def zap_spider(target: str) -> List[str]:
    log.info(f"\n{'─'*60}")
    log.info("  ZAP Spider")
    log.info(f"{'─'*60}")
    try:
        sid = zap.spider_scan(target, maxChildren="50", recurse="true", subtreeOnly="true")
        t0 = time.time()
        while True:
            st = zap.spider_status(sid)
            if st >= 100:
                break
            if time.time() - t0 > SPIDER_MAX_DURATION * 60:
                zap.spider_stop(sid)
                log.info("  ⏱ Timeout")
                break
            log.info(f"  {st}%")
            time.sleep(3)
        urls = zap.spider_results(sid)
        scoped = [u for u in urls if _in_scope(u, target)]
        log.info(f"  ✅ {len(scoped)} in-scope URLs")
        return scoped
    except Exception as exc:
        log.error(f"  ❌ {exc}")
        return []

def wait_passive_scan():
    log.info(f"\n{'─'*60}")
    log.info("  Passive scan …")
    log.info(f"{'─'*60}")
    try:
        deadline = time.time() + 120
        while True:
            r = zap.pscan_remaining()
            if r <= 0:
                break
            if time.time() > deadline:
                log.info("  ⏱ Timeout")
                break
            log.info(f"  remaining: {r}")
            time.sleep(2)
        log.info("  ✅ Done")
    except Exception as exc:
        log.warning(f"  ⚠ {exc}")


# ═════════════════════════════════════════════════════════════════
# DISCOVERY ORCHESTRATION (mode-dependent)
# ═════════════════════════════════════════════════════════════════

async def run_discovery_mode_a(target: str, session: BypassSession) -> dict:
    crawler = BypassCrawler(
        target=target, zap_proxy=ZAP_BASE_URL,
        session=session, max_pages=BYPASS_MAX_PAGES,
    )
    stats = await crawler.crawl()
    wait_passive_scan()
    return stats


def run_discovery_mode_b(target: str) -> dict:
    browse_through_zap(target)
    spider_urls = zap_spider(target)
    page_urls = [u for u in spider_urls if _url_type(u) in ("page", "other")][:30]
    if page_urls:
        browse_through_zap(target, page_urls)
    wait_passive_scan()
    return {"spider_urls": len(spider_urls), "method": "cookie_inject"}


def run_discovery_mode_c(target: str) -> dict:
    browse_through_zap(target)
    spider_urls = zap_spider(target)
    page_urls = [u for u in spider_urls if _url_type(u) in ("page", "other")][:30]
    if page_urls:
        browse_through_zap(target, page_urls)
    wait_passive_scan()
    return {"spider_urls": len(spider_urls), "method": "normal"}


# ═════════════════════════════════════════════════════════════════
# EXTRACTION (same for all modes — reads from ZAP message DB)
# ═════════════════════════════════════════════════════════════════

def extract_forms(target: str, messages: list = None) -> list:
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
                    if itype in ("submit","button","image","reset") or not name:
                        continue
                    params.append(name)
                    det = {"name": name, "type": itype if inp.name == "input" else inp.name, "required": inp.has_attr("required")}
                    if inp.name == "textarea":
                        orig[name] = inp.get_text() or ""
                    elif inp.name == "select":
                        opts = [o.get("value", o.get_text()) for o in inp.find_all("option")]
                        sel = inp.find("option", selected=True)
                        orig[name] = sel.get("value", "") if sel else opts[0] if opts else ""
                        det["options"] = opts
                    elif itype == "hidden":
                        orig[name] = inp.get("value", ""); has_hidden = True; det["hidden"] = True
                    elif itype == "file":
                        orig[name] = ""; has_file = True; det["file_upload"] = True
                    elif itype == "checkbox":
                        orig[name] = "checked" if inp.has_attr("checked") else ""
                    elif itype == "radio":
                        if inp.has_attr("checked"): orig[name] = inp.get("value", "on")
                        elif name not in orig: orig[name] = ""
                    else:
                        orig[name] = inp.get("value", "")
                    for a in ("maxlength","minlength","pattern","min","max","placeholder"):
                        if inp.has_attr(a): det[a] = inp[a]
                    details.append(det)
                af = urljoin(page_url, action) if action else page_url
                key = f"FORM|{af}|{method}|{','.join(sorted(params))}"
                if tracker.is_duplicate(key): continue
                forms.append({"source_url": page_url, "form_index": idx, "form_id": fid, "form_name": fname, "method": method, "action": action, "action_full": af, "enctype": enctype, "params": params, "param_details": details, "original_values": orig, "has_file_upload": has_file, "has_hidden_fields": has_hidden})
        except Exception:
            continue
    return forms


def extract_get_params(target: str) -> list:
    result, tracker = [], SurfaceTracker()
    for url in zap.urls(baseurl=target):
        if not _in_scope(url, target): continue
        parsed = urlparse(url)
        if not parsed.query: continue
        qs = parse_qs(parsed.query)
        base = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
        key = f"GET|{base}|{','.join(sorted(qs.keys()))}"
        if tracker.is_duplicate(key): continue
        result.append({"url": url, "base_url": base, "method": "GET", "params": list(qs.keys()), "sample_values": {k: v[0] if len(v)==1 else v for k,v in qs.items()}, "query_string": parsed.query})
    return result


def extract_post_endpoints(target: str, messages: list = None) -> list:
    eps, tracker = [], SurfaceTracker()
    msgs = messages if messages is not None else zap.messages(baseurl=target)
    for msg in msgs:
        try:
            rh = msg.get("requestHeader", ""); rb = msg.get("requestBody", "")
            if not rh.startswith("POST"): continue
            um = re.match(r"POST\s+(\S+)", rh)
            if not um: continue
            full = _full_url(um.group(1), rh, target)
            if not _in_scope(full, target): continue
            ct_m = re.search(r"Content-Type:\s*([^\r\n;]+)", rh, re.I)
            ct = ct_m.group(1).strip() if ct_m else "unknown"
            params: dict = {}
            if "x-www-form-urlencoded" in ct: params = {k: v[0] if len(v)==1 else v for k,v in parse_qs(rb).items()}
            elif "json" in ct:
                try: params = json.loads(rb)
                except: params = {"_raw": rb[:500]}
            elif "multipart" in ct: params = {n: "" for n in re.findall(r'name="([^"]+)"', rb)}
            elif rb: params = {"_raw": rb[:500]}
            names = sorted(params.keys()) if isinstance(params, dict) else []
            key = f"POST|{full.split('?')[0]}|{','.join(names)}"
            if tracker.is_duplicate(key): continue
            eps.append({"url": full, "method": "POST", "content_type": ct, "params": names, "sample_values": params})
        except Exception: continue
    return eps


def extract_cookies_surface(target: str, messages: list = None) -> list:
    cookies, seen = [], set()
    msgs = messages if messages is not None else zap.messages(baseurl=target)
    for msg in msgs:
        try:
            rh = msg.get("responseHeader", ""); qh = msg.get("requestHeader", "")
            if not _in_scope(qh, target): continue
            for m in re.finditer(r"Set-Cookie:\s*(.+?)[\r\n]", rh, re.I):
                parts = m.group(1).strip().split(";")
                if "=" not in parts[0]: continue
                name, val = parts[0].split("=", 1); name = name.strip()
                if name in seen: continue
                seen.add(name)
                attrs: dict = {}
                for pt in parts[1:]:
                    pt = pt.strip()
                    if "=" in pt: k,v = pt.split("=",1); attrs[k.strip().lower()] = v.strip()
                    elif pt: attrs[pt.lower()] = True
                cookies.append({"name": name, "sample_value": val.strip()[:120], "httponly": attrs.get("httponly",False) is True, "secure": attrs.get("secure",False) is True, "samesite": attrs.get("samesite","not set"), "path": attrs.get("path","/"), "domain": attrs.get("domain","")})
        except Exception: continue
    return cookies


def extract_headers(target: str, messages: list = None) -> dict:
    SEC = ["x-frame-options","content-security-policy","x-content-type-options","x-xss-protection","strict-transport-security","referrer-policy","permissions-policy"]
    CORS = ["access-control-allow-origin","access-control-allow-methods","access-control-allow-headers","access-control-allow-credentials"]
    INFO = ["server","x-powered-by","x-aspnet-version","x-aspnetmvc-version"]
    found: dict = {}
    msgs = messages if messages is not None else zap.messages(baseurl=target)
    for msg in msgs[:500]:
        try:
            rh = msg.get("responseHeader",""); qh = msg.get("requestHeader","")
            if not _in_scope(qh, target): continue
            for h in SEC+CORS+INFO:
                hm = re.search(rf"{h}:\s*(.+?)[\r\n]", rh, re.I)
                if hm: found.setdefault(h,{"name":h,"values":set()})["values"].add(hm.group(1).strip())
        except Exception: continue
    fl = [{"name":d["name"],"values":list(d["values"]),"category":"security" if d["name"] in SEC else "cors" if d["name"] in CORS else "info_disclosure"} for d in found.values()]
    return {"found_headers":fl,"missing_security_headers":[h for h in SEC if h not in found],"cors_configured":any(h in found for h in CORS),"info_disclosure":[f for f in fl if f["category"]=="info_disclosure"]}


def extract_api_endpoints(target: str, messages: list = None) -> list:
    API = ["/api/","/rest/","/v1/","/v2/","/v3/","/graphql","/ws/","/service/","/services/"]
    eps, tracker = [], SurfaceTracker()
    msgs = messages if messages is not None else zap.messages(baseurl=target)
    for msg in msgs:
        try:
            rh = msg.get("requestHeader",""); rsp = msg.get("responseHeader",""); rb = msg.get("requestBody","")
            mm = re.match(r"(\w+)\s+(\S+)", rh)
            if not mm: continue
            method, path = mm.group(1), mm.group(2)
            full = _full_url(path, rh, target)
            if not _in_scope(full, target): continue
            is_api = any(pat in path.lower() for pat in API)
            ct_m = re.search(r"Content-Type:\s*([^\r\n;]+)", rsp, re.I)
            rct = ct_m.group(1).strip() if ct_m else ""
            if any(t in rct.lower() for t in ("json","xml","soap")): is_api = True
            acc = re.search(r"Accept:\s*([^\r\n]+)", rh, re.I)
            if acc and any(t in acc.group(1).lower() for t in ("json","xml")): is_api = True
            if not is_api: continue
            base = full.split("?")[0]; key = f"API|{base}|{method}"
            if tracker.is_duplicate(key): continue
            ep: dict = {"url":full,"base_url":base,"method":method,"response_content_type":rct}
            parsed = urlparse(full)
            if parsed.query: ep["query_params"] = list(parse_qs(parsed.query).keys())
            if method in ("POST","PUT","PATCH","DELETE"):
                qct = re.search(r"Content-Type:\s*([^\r\n;]+)", rh, re.I)
                ep["request_content_type"] = qct.group(1).strip() if qct else ""
                if rb: ep["request_body_sample"] = rb[:500]
            eps.append(ep)
        except Exception: continue
    return eps


def extract_js_files(target: str, messages: list = None) -> list:
    seen, js = set(), []
    for url in zap.urls(baseurl=target):
        if not _in_scope(url, target) or url in seen: continue
        if url.lower().endswith(".js") or ".js?" in url.lower():
            seen.add(url); js.append({"url":url,"filename":os.path.basename(urlparse(url).path)})
    msgs = messages if messages is not None else zap.messages(baseurl=target)
    for msg in msgs[:2000]:
        try:
            rh = msg.get("responseHeader",""); qh = msg.get("requestHeader","")
            if "javascript" not in rh.lower(): continue
            um = re.match(r"\w+\s+(\S+)", qh)
            if not um: continue
            full = _full_url(um.group(1), qh, target)
            if full not in seen and _in_scope(full, target): seen.add(full); js.append({"url":full,"filename":os.path.basename(urlparse(full).path)})
        except Exception: continue
    return js


def extract_all_urls(target: str) -> list:
    seen, out = set(), []
    for url in zap.urls(baseurl=target):
        if not _in_scope(url,target) or url in seen: continue
        seen.add(url); p = urlparse(url)
        out.append({"url":url,"path":p.path,"has_params":bool(p.query),"type":_url_type(url)})
    return out


def extract_zap_params(target: str) -> dict:
    cats = {"url":[],"form":[],"cookie":[],"header":[],"other":[]}
    try:
        for entry in zap.params_list():
            site = entry.get("site","")
            if not _in_scope(site,target) and site != urlparse(target).netloc: continue
            for p in entry.get("params",[]):
                info = {"site":site,"name":p.get("name",""),"type":p.get("type",""),"times_used":p.get("timesUsed",0)}
                pt = p.get("type","").lower()
                bucket = "url" if "url" in pt or "query" in pt else "form" if "form" in pt or "post" in pt else "cookie" if "cookie" in pt else "header" if "header" in pt else "other"
                cats[bucket].append(info)
    except Exception as exc: log.warning(f"  ⚠ params: {exc}")
    return cats


def extract_redirects(target: str, messages: list = None) -> list:
    out, seen = [], set()
    msgs = messages if messages is not None else zap.messages(baseurl=target)
    for msg in msgs:
        try:
            rh = msg.get("responseHeader",""); qh = msg.get("requestHeader","")
            sm = re.search(r"HTTP/\S+\s+(\d+)", rh)
            if not sm: continue
            code = int(sm.group(1))
            if code < 300 or code >= 400: continue
            um = re.match(r"\w+\s+(\S+)", qh)
            if not um: continue
            src = _full_url(um.group(1), qh, target)
            loc = re.search(r"Location:\s*(\S+)", rh, re.I)
            dst = loc.group(1) if loc else "unknown"
            key = f"{src}|{dst}"
            if key in seen: continue
            seen.add(key)
            out.append({"from_url":src,"to_url":dst,"status_code":code})
        except Exception: continue
    return out


def run_extraction(target: str) -> dict:
    """Run all extractors and populate _surfaces storage."""
    global _surfaces, _cache_loaded

    log.info("\n  🏥 ZAP health check …")
    for attempt in range(3):
        if zap.is_alive():
            log.info("  ✅ ZAP responsive")
            break
        log.warning(f"  ⚠ ZAP not responding ({attempt+1}/3)")
        time.sleep(5)
    else:
        log.error("  ❌ ZAP not responding — returning empty")
        return {}

    log.info(f"\n  📥 Fetching messages from ZAP...")
    log.info(f"     (limit: {MAX_ZAP_MESSAGES}, batch: {MESSAGE_BATCH_SIZE})")

    try:
        messages = zap.messages(baseurl=target, use_cache=False)
        log.info(f"  ✅ Retrieved {len(messages)} messages")
    except Exception as exc:
        log.error(f"  ❌ Failed to fetch messages: {exc}")
        messages = []

    if not messages:
        log.warning("  ⚠ No messages to process - extraction may be empty")

    EXTRACTORS = [
        ("forms", lambda t: extract_forms(t, messages)),
        ("get_parameters", extract_get_params),
        ("post_endpoints", lambda t: extract_post_endpoints(t, messages)),
        ("cookies", lambda t: extract_cookies_surface(t, messages)),
        ("headers", lambda t: extract_headers(t, messages)),
        ("api_endpoints", lambda t: extract_api_endpoints(t, messages)),
        ("javascript_files", lambda t: extract_js_files(t, messages)),
        ("urls", extract_all_urls),
        ("zap_parameters", extract_zap_params),
        ("redirects", lambda t: extract_redirects(t, messages)),
    ]
    DESC = {
        "forms":"HTML forms", "get_parameters":"GET params",
        "post_endpoints":"POST endpoints", "cookies":"Cookies",
        "headers":"Security headers", "api_endpoints":"API endpoints",
        "javascript_files":"JS files", "urls":"All URLs",
        "zap_parameters":"ZAP params", "redirects":"Redirects",
        "file_uploads":"File uploads", "hidden_fields":"Hidden fields",
    }

    _surfaces = {}
    _cache_loaded = False

    surfaces_temp: dict = {}
    for i, (name, fn) in enumerate(EXTRACTORS, 1):
        log.info(f"\n  [{i:2d}/{len(EXTRACTORS)}] {name} …")
        try:
            data = fn(target)
        except Exception as exc:
            log.error(f"  ❌ {name}: {exc}")
            data = [] if name not in ("headers", "zap_parameters") else {}
        cnt = len(data) if isinstance(data, list) else sum(len(v) for v in data.values() if isinstance(v, list)) if isinstance(data, dict) else "—"
        log.info(f"         → {cnt}")
        surfaces_temp[name] = {"description": DESC.get(name, name), "data": data}
        _surfaces[name] = data

    # Add derived surfaces
    fd = surfaces_temp.get("forms", {}).get("data", [])
    file_uploads = [f for f in fd if f.get("has_file_upload")]
    hidden_fields = [f for f in fd if f.get("has_hidden_fields")]

    surfaces_temp["file_uploads"] = {"description": DESC["file_uploads"], "data": file_uploads}
    surfaces_temp["hidden_fields"] = {"description": DESC["hidden_fields"], "data": hidden_fields}

    _surfaces["file_uploads"] = file_uploads
    _surfaces["hidden_fields"] = hidden_fields

    # ── Save single file: attack_surface.json ──
    _save_surfaces_cache()
    _cache_loaded = True

    return surfaces_temp


# ═════════════════════════════════════════════════════════════════
# MAIN PIPELINE
# ═════════════════════════════════════════════════════════════════

async def extract_all_attack_surfaces(target: str | None = None) -> dict:
    """
    Main entry point. Extracts all attack surfaces from target.

    Saves a single file: attack_surface.json in the same directory
    as this script. Available via get_attack_surface(name) afterward.

    Args:
        target: URL to scan. Defaults to TARGET_URL env variable.

    Returns:
        dict with all surfaces
    """
    global _surfaces

    target = target or TARGET_URL
    t0 = time.time()

    log.info(f"\n{'═'*70}")
    log.info(f"  ZAP ATTACK SURFACE EXTRACTOR (Dual-Mode)")
    log.info(f"  Target   : {target}")
    log.info(f"  ZAP      : {ZAP_BASE_URL}")
    log.info(f"  Engine   : {BROWSER_ENGINE}")
    log.info(f"  Msg Limit: {MAX_ZAP_MESSAGES} (batch: {MESSAGE_BATCH_SIZE})")
    log.info(f"  Output   : {SURFACES_CACHE_FILE}")
    log.info(f"{'═'*70}")

    if not zap.is_alive():
        log.error(f"  ❌ ZAP not reachable at {ZAP_BASE_URL}")
        return {}
    log.info(f"  ✅ ZAP {zap.version()}")

    if CLEAR_ZAP_SESSION:
        zap.clear_session()

    session = BypassSession(target=target, refresh_interval=COOKIE_REFRESH_INTERVAL)

    try:
        # ── Phase 1: WAF detection + cookie harvest ──
        if not SKIP_BYPASS:
            await session.start()
        else:
            log.info("\n  ⏭ Bypass skipped")

        # ── Phase 2+3+4: Mode-dependent discovery ──
        log.info(f"\n{'═'*70}")
        log.info(f"  DISCOVERY — Mode: {session.bypass_mode}")
        log.info(f"{'═'*70}")

        discovery_stats = {}

        if session.bypass_mode == "tls_proxy":
            await session.start_keepalive()
            discovery_stats = await run_discovery_mode_a(target, session)

        elif session.bypass_mode == "cookie_inject":
            inject_cookies_into_zap(session, target)
            access_ok = verify_zap_access(target)

            if access_ok:
                await session.start_keepalive()
                loop = asyncio.get_event_loop()
                discovery_stats = await loop.run_in_executor(
                    None, run_discovery_mode_b, target
                )
            else:
                log.warning("  ⚠ Cookie inject failed → falling back to Mode A")
                session._bypass_mode = "tls_proxy"
                await session.start_keepalive()
                discovery_stats = await run_discovery_mode_a(target, session)

        else:
            loop = asyncio.get_event_loop()
            discovery_stats = await loop.run_in_executor(
                None, run_discovery_mode_c, target
            )

        # ── Phase 5: Extract ──
        log.info(f"\n{'═'*70}")
        log.info("  EXTRACTION")
        log.info(f"{'═'*70}")

        zap.invalidate_cache()

        loop = asyncio.get_event_loop()
        surfaces = await loop.run_in_executor(None, run_extraction, target)

        if not surfaces:
            log.error("  ❌ No surfaces extracted")
            return {}

        harvest = session.get_harvest_info()

    finally:
        log.info(f"\n{'─'*60}")
        log.info("  CLEANUP")
        log.info(f"{'─'*60}")
        if session.alive:
            await session.stop()
        zap.replacer_remove(REPLACER_RULE_DESC)

    # ── Final summary ──
    elapsed = round(time.time() - t0, 2)
    log.info(f"\n{'═'*70}")
    log.info("  COMPLETE")
    log.info(f"{'═'*70}")
    log.info(f"  Target     {target}")
    log.info(f"  WAF        {harvest.get('waf_type','none')} | Mode: {harvest.get('bypass_mode','none')}")
    log.info(f"  Elapsed    {elapsed}s")
    for n, s in surfaces.items():
        c = len(s["data"]) if isinstance(s["data"], list) else "complex"
        log.info(f"  {n:24s}  {c}")
    log.info(f"  Output     {SURFACES_CACHE_FILE}")
    log.info(f"{'═'*70}\n")

    return surfaces


def main():
    asyncio.run(extract_all_attack_surfaces())


if __name__ == "__main__":
    main()