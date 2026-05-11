
## zap_scanner.py

#!/usr/bin/env python3
"""
Simple ZAP Scanner
- Spider
- Active Scan
- Reports (HTML + JSON)

Usage:
    python scanner.py -t https://example.com

Directory layout expected:
    main/
    ├── Output/          ← reports land here (auto-created)
    └── zap/
        └── scanner.py
"""

import os
import re
import sys
import time
import json
import argparse
import requests
from datetime import datetime
from urllib.parse import urlparse
from dotenv import load_dotenv

import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# ============================================================================
# CONFIGURATION
# ============================================================================

ZAP_HOST = '127.0.0.1'
ZAP_PORT = 8080
ZAP_API_KEY = ''

SPIDER_MAX_DURATION = 50         # Minutes
ACTIVE_SCAN_MAX_DURATION = 300   # Minutes

# ============================================================================
# SCANNER
# ============================================================================

class ZAPScanner:

    def __init__(self, target_url):
        self.target_url = target_url
        self.zap_url = f'http://{ZAP_HOST}:{ZAP_PORT}'

        _zap_dir  = os.path.dirname(os.path.abspath(__file__))
        _main_dir = os.path.dirname(_zap_dir)

        # Sanitise the target netloc so it's safe to use as a folder name
        # e.g. "www.example.com" → "www.example.com"  |  "192.168.1.1:8080" → "192.168.1.1_8080"
        _url_name = re.sub(r"[^\w\-.]", "_", urlparse(target_url).netloc) or "target"

        # Final output path:  .../main/Output/<url_name>/
        self.output_dir = os.path.join(_main_dir, "Output", _url_name)
        os.makedirs(self.output_dir, exist_ok=True)

    # -------------------------------------------------------------------------

    def _api(self, endpoint, params=None):
        """Make a ZAP API call and return parsed JSON, or None on failure."""
        if params is None:
            params = {}
        params['apikey'] = ZAP_API_KEY
        try:
            r = requests.get(
                f'{self.zap_url}/{endpoint}',
                params=params,
                timeout=300
            )
            if r.status_code == 200:
                return r.json()
        except Exception as e:
            print(f"    [!] API error: {e}")
        return None

    # -------------------------------------------------------------------------

    def check_zap(self):
        """Verify that ZAP is reachable."""
        print("[*] Checking ZAP connection...")
        result = self._api('JSON/core/view/version/')
        if result:
            print(f"    [+] ZAP Version: {result.get('version', 'unknown')}")
            return True
        print(f"    [!] Cannot connect to ZAP at {self.zap_url}")
        return False

    # -------------------------------------------------------------------------

    def access_target(self):
        """
        Load the target URL through ZAP's proxy so ZAP learns about it
        before the spider runs.
        """
        print(f"\n[*] Accessing target...")
        try:
            proxies = {'http': self.zap_url, 'https': self.zap_url}
            r = requests.get(
                self.target_url,
                proxies=proxies,
                verify=False,
                timeout=30
            )
            print(f"    [+] Status: {r.status_code}")
            time.sleep(2)
        except Exception as e:
            print(f"    [!] Error: {e}")

    # -------------------------------------------------------------------------

    def spider(self):
        """Run the ZAP spider and return the number of URLs discovered."""
        print(f"\n[*] Running Spider...")
        result = self._api('JSON/spider/action/scan/', {
            'url': self.target_url,
            'recurse': 'true'
        })
        if not result:
            print("    [!] Failed to start spider")
            return 0

        scan_id = result.get('scan', '0')
        start   = time.time()
        timeout = SPIDER_MAX_DURATION * 60

        while True:
            status   = self._api('JSON/spider/view/status/', {'scanId': scan_id})
            progress = int(status.get('status', 0)) if status else 0
            print(
                f"    Progress: {progress}% | Elapsed: {int(time.time() - start)}s",
                end='\r'
            )

            if progress >= 100:
                print()   # newline after the \r progress line
                break

            if time.time() - start >= timeout:
                print(f"\n    [!] Timeout — stopping spider...")
                self._api('JSON/spider/action/stop/', {'scanId': scan_id})
                break

            time.sleep(2)

        results = self._api('JSON/spider/view/results/', {'scanId': scan_id})
        urls    = results.get('results', []) if results else []
        print(f"    [+] Found {len(urls)} URLs")
        return len(urls)

    # -------------------------------------------------------------------------

    def active_scan(self):
        """Run ZAP's active scan and return the total alert count."""
        print(f"\n[*] Running Active Scan...")
        result = self._api('JSON/ascan/action/scan/', {
            'url': self.target_url,
            'recurse': 'true'
        })
        if not result:
            print("    [!] Failed to start active scan")
            return 0

        scan_id = result.get('scan', '0')
        start   = time.time()
        timeout = ACTIVE_SCAN_MAX_DURATION * 60

        while True:
            status   = self._api('JSON/ascan/view/status/', {'scanId': scan_id})
            progress = int(status.get('status', 0)) if status else 0

            alerts = self._api('JSON/core/view/numberOfAlerts/', {'baseurl': self.target_url})
            count  = int(alerts.get('numberOfAlerts', 0)) if alerts else 0

            print(
                f"    Progress: {progress}% | Alerts: {count} | Elapsed: {int(time.time() - start)}s",
                end='\r'
            )

            if progress >= 100:
                print()
                break

            if time.time() - start >= timeout:
                print(f"\n    [!] Timeout — stopping scan...")
                self._api('JSON/ascan/action/stop/', {'scanId': scan_id})
                break

            time.sleep(5)

        alerts = self._api('JSON/core/view/numberOfAlerts/', {'baseurl': self.target_url})
        count  = int(alerts.get('numberOfAlerts', 0)) if alerts else 0
        print(f"    [+] Found {count} alerts")
        return count

    def generate_reports(self):
        """
        Pull HTML and JSON reports from ZAP and save them to self.output_dir.

        Returns
        -------
        html_path : str or None
        json_path : str or None
        """
        html_file = os.path.join(self.output_dir, 'alerts.html')
        json_file = os.path.join(self.output_dir, 'alerts.json')
        html_ok   = False
        json_ok   = False

        # ── HTML report ──────────────────────────────────────────────────────
        print("\n[*] Generating HTML report...")
        try:
            r = requests.get(
                f'{self.zap_url}/OTHER/core/other/htmlreport/',
                params={'apikey': ZAP_API_KEY},
                timeout=120
            )
            if r.status_code == 200:
                with open(html_file, 'w', encoding='utf-8') as f:
                    f.write(r.text)
                print(f"    [+] Saved: {html_file}")
                html_ok = True
            else:
                print(f"    [!] Failed — HTTP {r.status_code}")
        except Exception as e:
            print(f"    [!] Error: {e}")

        # ── JSON report ──────────────────────────────────────────────────────
        print("\n[*] Generating JSON report...")
        try:
            result = self._api('JSON/core/view/alerts/', {
                'baseurl': self.target_url,
                'start':   '0',
                'count':   '9999'
            })
            if result and 'alerts' in result:
                with open(json_file, 'w', encoding='utf-8') as f:
                    json.dump(result, f, indent=2)
                print(f"    [+] Saved: {json_file}")
                json_ok = True
            else:
                print("    [!] Failed to retrieve alerts from ZAP")
        except Exception as e:
            print(f"    [!] Error: {e}")

        return (html_file if html_ok else None,
                json_file if json_ok else None)

    # -------------------------------------------------------------------------

    def run(self):
        """Orchestrate the full scan pipeline."""
        print("\n" + "=" * 50)
        print(" ZAP SCANNER")
        print("=" * 50)
        print(f" Target : {self.target_url}")
        print(f" ZAP    : {self.zap_url}")
        print(f" Output : {self.output_dir}")
        print("=" * 50 + "\n")

        if not self.check_zap():
            return False

        self.access_target()
        urls   = self.spider()
        alerts = self.active_scan()
        html, jsonf = self.generate_reports()

        print("\n" + "=" * 50)
        print(" SCAN COMPLETE")
        print("=" * 50)
        print(f"  URLs Found   : {urls}")
        print(f"  Alerts Found : {alerts}")
        print(f"  HTML Report  : {html  or 'Failed'}")
        print(f"  JSON Report  : {jsonf or 'Failed'}")
        print("=" * 50 + "\n")

        return True


# ============================================================================
# MAIN
# ============================================================================

def main():
    load_dotenv(override=True)

    parser = argparse.ArgumentParser(description='Simple ZAP Scanner')
    parser.add_argument('-t', '--target', help='Target URL')
    args = parser.parse_args()

    target = args.target or os.getenv('TARGET_URL')

    if not target:
        print("[!] Error: No target URL provided.")
        print("    Use -t/--target or set TARGET_URL in a .env file.")
        sys.exit(1)

    parsed = urlparse(target)
    if not parsed.scheme or not parsed.netloc:
        print(f"[!] Invalid URL: {target}")
        sys.exit(1)

    scanner = ZAPScanner(target)
    success = scanner.run()
    sys.exit(0 if success else 1)


if __name__ == '__main__':
    main()