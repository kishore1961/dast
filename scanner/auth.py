## auth.py

import logging
import requests
from urllib.parse import urljoin, urlparse
from bs4 import BeautifulSoup

log = logging.getLogger("auth")


class AuthHandler:
    def __init__(self, target_url: str, username: str, password: str):
        self.target_url     = target_url
        self.username       = username
        self.password       = password

        self.session        = requests.Session()
        self.session.verify = False

        self.username_field = ""
        self.password_field = ""
        self.csrf_field     = ""
        self.csrf_value     = ""
        self.form_action    = ""

        self.cookies        = []
        self.cookie_header  = ""
        self.landing_url    = ""  # ← NEW: page after login
        self.user_agent     = (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) "
            "Chrome/131.0.0.0 Safari/537.36"
        )

    def detect_login_form(self) -> bool:
        log.info(f"  🔍 Detecting login form: {self.target_url}")
        try:
            resp = self.session.get(
                self.target_url, timeout=15, verify=False,
                headers={"User-Agent": self.user_agent}
            )
            soup = BeautifulSoup(resp.text, "html.parser")

            for form in soup.find_all("form"):
                pwd = form.find("input", {"type": "password"})
                if not pwd:
                    continue

                self.password_field = pwd.get("name", "password")

                for inp in form.find_all("input"):
                    if inp.get("type", "text").lower() in ("text", "email"):
                        self.username_field = inp.get("name", "username")
                        break

                for inp in form.find_all("input", {"type": "hidden"}):
                    self.csrf_field = inp.get("name", "")
                    self.csrf_value = inp.get("value", "")

                action = form.get("action", "")
                self.form_action = urljoin(self.target_url, action) if action else self.target_url

                log.info(f"  ✅ Form found:")
                log.info(f"     Action   : {self.form_action}")
                log.info(f"     Username : {self.username_field}")
                log.info(f"     Password : {self.password_field}")
                log.info(f"     CSRF     : {self.csrf_field or 'None'}")
                return True

            log.warning("  ⚠ No login form found")
            return False

        except Exception as e:
            log.error(f"  ❌ Form detection failed: {e}")
            return False

    def login(self) -> bool:
        log.info(f"  🔐 Logging in as: {self.username}")
        try:
            resp = self.session.get(
                self.target_url, timeout=15, verify=False,
                headers={"User-Agent": self.user_agent}
            )
            soup = BeautifulSoup(resp.text, "html.parser")

            if self.csrf_field:
                hidden = soup.find("input", {"name": self.csrf_field})
                if hidden:
                    self.csrf_value = hidden.get("value", "")
                    log.info(f"  🔑 CSRF: {self.csrf_value[:30]}...")

            data = {
                self.username_field: self.username,
                self.password_field: self.password,
            }
            if self.csrf_field and self.csrf_value:
                data[self.csrf_field] = self.csrf_value

            for inp in soup.find_all("input", {"type": "submit"}):
                name = inp.get("name", "")
                val  = inp.get("value", "")
                if name:
                    data[name] = val
                    log.info(f"  🔘 Submit: {name}={val}")

            log.info(f"  📤 POST → {self.form_action}")

            resp = self.session.post(
                self.form_action,
                data=data,
                timeout=15,
                verify=False,
                allow_redirects=True,
                headers={"User-Agent": self.user_agent}
            )

            log.info(f"  📥 Status : {resp.status_code}")
            log.info(f"  📥 URL    : {resp.url}")

            if self._verify_login(resp):
                log.info("  ✅ Login successful!")
                self.landing_url = resp.url  # ← NEW: store landing page
                log.info(f"  🏠 Landing URL: {self.landing_url}")
                self._build_cookies()
                return True
            else:
                log.error("  ❌ Login failed")
                return False

        except Exception as e:
            log.error(f"  ❌ Login error: {e}")
            return False

    def _verify_login(self, resp) -> bool:
        soup       = BeautifulSoup(resp.text, "html.parser")
        page_text  = resp.text.lower()
        login_path = urlparse(self.target_url).path
        resp_path  = urlparse(resp.url).path

        if resp_path != login_path:
            log.info(f"  ✅ Signal 1: URL changed → {resp.url}")
            return True

        if not soup.find("input", {"type": "password"}):
            log.info("  ✅ Signal 2: Login form gone")
            return True

        for pattern in ["logout", "signout", "sign out", "sign off", "log out"]:
            if pattern in page_text:
                log.info(f"  ✅ Signal 3: '{pattern}' found")
                return True

        if self.username.lower() in page_text:
            log.info(f"  ✅ Signal 4: Username in response")
            return True

        for pattern in ["invalid", "incorrect", "wrong password", "login failed"]:
            if pattern in page_text:
                log.warning(f"  ❌ Error: '{pattern}'")
                return False

        if self.session.cookies:
            log.info(f"  ✅ Signal 6: Session cookies present")
            return True

        return False

    def _build_cookies(self):
        domain = urlparse(self.target_url).netloc.split(":")[0]
        self.cookies = []
        for name, value in self.session.cookies.get_dict().items():
            self.cookies.append({
                "name":   name,
                "value":  value,
                "domain": domain,
                "path":   "/",
            })
        self.cookie_header = "; ".join(
            f"{c['name']}={c['value']}" for c in self.cookies
        )
        log.info(f"  🍪 {len(self.cookies)} cookies: {self.cookie_header[:80]}...")

    def run(self) -> bool:
        if not self.detect_login_form():
            return False
        if not self.login():
            return False
        return True