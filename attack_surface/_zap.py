### _zap.py

import re
import time
import requests

from ._config import ZAP_BASE_URL, ZAP_API_KEY, MAX_ZAP_MESSAGES, MESSAGE_BATCH_SIZE, log


class ZapAPI:
    def __init__(self, base_url: str, api_key: str):
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self._session = requests.Session()
        self._session.proxies = {"http": None, "https": None}
        self._session.verify = False
        self._messages_cache: list = []
        self._messages_cache_target: str = ""

    def _call(self, endpoint: str, params: dict = None, retries: int = 3, timeout: int = 120) -> dict:
        params = params or {}
        params["apikey"] = self.api_key
        url = f"{self.base_url}/JSON/{endpoint}/"
        for attempt in range(retries):
            try:
                resp = self._session.get(url, params=params, timeout=timeout)
                resp.raise_for_status()
                return resp.json()
            except Exception as e:
                if attempt < retries - 1:
                    time.sleep((attempt + 1) * 5)
                else:
                    raise
        return {}

    def version(self) -> str:
        return self._call("core/view/version", timeout=30).get("version", "?")

    def is_alive(self) -> bool:
        try:
            self.version()
            return True
        except:
            return False

    def clear_session(self) -> bool:
        try:
            self._call("core/action/newSession", {"name": "", "overwrite": "true"}, timeout=60)
            self._messages_cache = []
            return True
        except:
            return False

    def messages(self, baseurl: str = "", limit: int = None, use_cache: bool = True) -> list:
        if limit is None:
            limit = MAX_ZAP_MESSAGES
        if use_cache and self._messages_cache and self._messages_cache_target == baseurl:
            return self._messages_cache[:limit]

        all_messages = []
        start = 0
        batch_size = MESSAGE_BATCH_SIZE

        while len(all_messages) < limit:
            p = {"start": str(start), "count": str(batch_size)}
            if baseurl:
                p["baseurl"] = baseurl
            try:
                batch = self._call("core/view/messages", p, timeout=45, retries=2).get("messages", [])
            except:
                break
            if not batch:
                break
            all_messages.extend(batch)
            start += len(batch)
            if len(batch) < batch_size:
                break

        self._messages_cache = all_messages
        self._messages_cache_target = baseurl
        return all_messages[:limit]

    def urls(self, baseurl: str = "") -> list:
        p = {"baseurl": baseurl} if baseurl else {}
        try:
            return self._call("core/view/urls", p, timeout=60).get("urls", [])
        except:
            return []

    def access_url(self, url: str) -> dict:
        return self._call("core/action/accessUrl", {"url": url, "followRedirects": "true"}, timeout=30)

    def set_user_agent(self, ua: str) -> dict:
        return self._call("core/action/setOptionDefaultUserAgent", {"String": ua}, timeout=15)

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

    def pscan_remaining(self) -> int:
        return int(self._call("pscan/view/recordsToScan", timeout=15).get("recordsToScan", "0"))

    def replacer_add(self, desc: str, matchstring: str, replacement: str):
        self._call("replacer/action/addRule", {
            "description": desc, "enabled": "true", "matchType": "REQ_HEADER",
            "matchRegex": "false", "matchString": matchstring, "replacement": replacement,
        }, timeout=15)

    def replacer_remove(self, desc: str):
        try:
            self._call("replacer/action/removeRule", {"description": desc}, timeout=15)
        except:
            pass

    def params_list(self) -> list:
        try:
            return self._call("params/view/params", timeout=60).get("Parameters", [])
        except:
            return []

    def invalidate_cache(self):
        self._messages_cache = []
        self._messages_cache_target = ""


zap = ZapAPI(ZAP_BASE_URL, ZAP_API_KEY)


