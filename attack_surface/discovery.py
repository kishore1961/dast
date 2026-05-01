## discovery.py

import time
from typing import List

from ._config import ZAP_BASE_URL, SPIDER_MAX_DURATION, sync_playwright, log
from ._zap import zap
from ._helpers import _in_scope


def browse_through_zap(target: str, urls: List[str] = None):
    pages = list(dict.fromkeys([target] + (urls or [])))
    for url in pages:
        try:
            with sync_playwright() as p:
                br = p.chromium.launch(headless=True, proxy={"server": ZAP_BASE_URL})
                ctx = br.new_context(ignore_https_errors=True)
                pg = ctx.new_page()
                pg.goto(url, wait_until="networkidle", timeout=30000)
                time.sleep(2)
                pg.close()
                br.close()
        except:
            pass


def zap_spider(target: str) -> List[str]:
    try:
        sid = zap.spider_scan(target, maxChildren="50", recurse="true", subtreeOnly="true")
        t0 = time.time()
        while True:
            st = zap.spider_status(sid)
            if st >= 100:
                break
            if time.time() - t0 > SPIDER_MAX_DURATION * 60:
                zap.spider_stop(sid)
                break
            time.sleep(3)
        urls = zap.spider_results(sid)
        return [u for u in urls if _in_scope(u, target)]
    except:
        return []


def wait_passive_scan():
    try:
        deadline = time.time() + 120
        while True:
            r = zap.pscan_remaining()
            if r <= 0 or time.time() > deadline:
                break
            time.sleep(2)
    except:
        pass


def run_discovery(target: str) -> dict:
    browse_through_zap(target)
    spider_urls = zap_spider(target)
    wait_passive_scan()
    return {"spider_urls": len(spider_urls)}