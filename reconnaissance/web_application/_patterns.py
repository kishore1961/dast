## _patterns.py
#
# Web-application-recon-specific regex/signature tables. Imports and reuses
# attack_surface/_patterns.py's TECH_PATTERNS/SECRET_PATTERNS/AUTH_PATTERNS/
# SENSITIVE_FILE_PATTERNS rather than duplicating them (see
# reconnaissance/web_application/README.md's relationship-to-attack_surface section) and
# adds the signature tables specific to techniques attack_surface/ doesn't cover: CMS
# marker paths, WAF fingerprints, and error/stack-trace signatures.

from attack_surface._patterns import (  # noqa: F401 - re-exported for technique modules
    TECH_PATTERNS, SECRET_PATTERNS, AUTH_PATTERNS, SENSITIVE_FILE_PATTERNS,
)

# ── API / GraphQL candidate paths (technique #7) ──────────────────────────────────
API_DOC_PATHS = [
    "/swagger.json", "/swagger.yaml", "/swagger-ui.html", "/swagger-ui/", "/api-docs",
    "/api-docs.json", "/openapi.json", "/openapi.yaml", "/v2/api-docs", "/v3/api-docs",
    "/api/swagger.json", "/api/docs", "/redoc", "/graphql", "/graphiql", "/gql",
    "/api/graphql", "/.well-known/openapi.json",
    "/swagger/", "/swagger/index.html", "/swagger/v1/swagger.json",
    "/swagger/v2/swagger.json", "/api/swagger/", "/api/swagger-ui.html",
]

GRAPHQL_INTROSPECTION_QUERY = {
    "query": "query IntrospectionQuery { __schema { queryType { name } types { name kind } } }"
}

# ── CMS marker paths & version-leaking files (technique #14) ─────────────────────
CMS_MARKERS = {
    "wordpress": {
        "paths": ["/wp-login.php", "/wp-content/", "/wp-includes/", "/wp-json/"],
        "version_files": ["/readme.html", "/wp-includes/version.php"],
        "version_regex": r"WordPress\s+([\d.]+)",
    },
    "drupal": {
        "paths": ["/sites/default/", "/misc/drupal.js", "/core/misc/drupal.js"],
        "version_files": ["/CHANGELOG.txt", "/core/CHANGELOG.txt"],
        "version_regex": r"Drupal\s+([\d.]+)",
    },
    "joomla": {
        "paths": ["/administrator/", "/components/", "/media/jui/"],
        "version_files": ["/administrator/manifests/files/joomla.xml"],
        "version_regex": r"<version>([\d.]+)</version>",
    },
}

# ── WAF fingerprints (technique #16): (waf_name, header_substring_or_body_regex) ─
# Format matches wafw00f-style signature checks: a WAF is flagged if a response
# (baseline OR a mildly malicious probe like ?id=' OR '1'='1) matches its signature.
WAF_SIGNATURES = [
    ("Cloudflare", ["cf-ray", "__cfduid", "cloudflare"]),
    ("AWS WAF / CloudFront", ["x-amzn-requestid", "awselb", "x-amz-cf-id"]),
    ("Akamai", ["akamaighost", "akamai"]),
    ("Imperva Incapsula", ["incap_ses", "visid_incap", "incapsula"]),
    ("F5 BIG-IP ASM", ["big-ip", "bigipserver", "f5-asm"]),
    ("Sucuri", ["sucuri", "x-sucuri-id"]),
    ("ModSecurity", ["mod_security", "modsecurity", "not acceptable"]),
    ("Barracuda", ["barra_counter_session", "barracuda"]),
    ("Fortinet FortiWeb", ["fortiwafsid", "fortiweb"]),
    ("Citrix NetScaler", ["ns_af", "citrix_ns_id", "netscaler"]),
]

# ── Error / stack-trace signatures (technique #13): (framework, regex) ────────────
ERROR_SIGNATURES = [
    ("PHP", r"(?:Fatal error|Parse error|Warning):.*?on line \d+"),
    ("PHP", r"in <b>.*?</b> on line <b>\d+</b>"),
    ("Java/Spring", r"(?:Exception|Error)\s+in\s+thread|org\.springframework\.[\w.]+Exception"),
    ("Java/Stacktrace", r"at\s+[\w.$]+\([\w.]+\.java:\d+\)"),
    (".NET", r"Server Error in '/' Application|System\.[\w.]+Exception"),
    (".NET", r"at\s+System\.[\w.]+\(.*?\)\s+in\s+[\w:\\.]+:line\s+\d+"),
    ("Python/Django", r"Traceback \(most recent call last\)|django\.core\.exceptions"),
    ("Python/Flask", r"werkzeug\.exceptions|flask\.app"),
    ("Node.js", r"at\s+[\w.$]+\s+\(.*?:\d+:\d+\)"),
    ("Ruby/Rails", r"ActionController::\w+|app/controllers/[\w_]+\.rb:\d+"),
    ("SQL", r"SQL syntax.*?MySQL|ORA-\d{5}|PostgreSQL.*?ERROR|SQLite.*?error"),
    ("Generic path leak", r"(?:/var/www/|/usr/local/|/home/[\w]+/|C:\\\\(?:inetpub|Users))[\w./\\-]+"),
]

# ── Dangerous/interesting HTTP methods (technique #10) ────────────────────────────
INTERESTING_METHODS = ["GET", "POST", "PUT", "DELETE", "TRACE", "OPTIONS", "PATCH", "CONNECT"]
RISKY_METHODS = {"PUT", "DELETE", "TRACE", "CONNECT"}

# ── Third-party integration classification (technique #15) ────────────────────────
THIRD_PARTY_CATEGORIES = {
    "analytics": ["google-analytics.com", "googletagmanager.com", "segment.io", "mixpanel.com", "hotjar.com"],
    "payment": ["stripe.com", "paypal.com", "braintreegateway.com", "checkout.com", "squareup.com"],
    "chat": ["intercom.io", "drift.com", "zendesk.com", "tawk.to", "livechatinc.com"],
    "cdn": ["cloudflare.com", "cloudfront.net", "akamaihd.net", "jsdelivr.net", "unpkg.com", "fastly.net"],
    "tag_manager": ["googletagmanager.com", "tealium.com"],
    "advertising": ["doubleclick.net", "googlesyndication.com", "facebook.net", "adroll.com"],
    "captcha": ["recaptcha.net", "gstatic.com/recaptcha", "hcaptcha.com"],
}

# ── Known third-party/vendor JS bundle markers (technique #8) ─────────────────────
# Confirmed against a real run: attack_surface/_patterns.py's SECRET_PATTERNS (reused
# by js_recon.py) matches generic strings like "password" inside minified vendor
# library code (e.g. swagger-ui-bundle.js's OAuth form-field variable names) and
# reports them as leaked secrets. Vendor bundles are never going to contain the
# target's own secrets, so js_recon.py skips secret-pattern matching (but still mines
# endpoints) for JS URLs matching these markers.
VENDOR_JS_MARKERS = [
    "swagger-ui", "jquery", "bootstrap.min", "bootstrap.bundle", "react.production",
    "react-dom.production", "vue.min", "vue.runtime", "angular.min", "lodash.min",
    "moment.min", "chart.min", "d3.min", "highcharts", "polyfill", "vendor.",
    "vendors~", "runtime~", "chunk-vendors", "-legacy.js", "webpack-runtime",
]

# ── Auth / SSO well-known paths (technique #12) ────────────────────────────────────
AUTH_WELLKNOWN_PATHS = [
    "/.well-known/openid-configuration",
    "/.well-known/oauth-authorization-server",
    "/.well-known/saml-metadata",
    "/oauth/authorize", "/oauth2/authorize", "/oauth/token", "/oauth2/token",
    "/login", "/signin", "/sso/login", "/auth/login", "/api/auth/login",
]
