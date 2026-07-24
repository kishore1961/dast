## _patterns.py
#
# domain_dns-specific signature tables: subdomain-takeover fingerprints and SPF/DMARC/
# DKIM TXT-record parsing patterns. Modeled on web_application/_patterns.py's
# WAF_SIGNATURES/CMS_MARKERS shape (name, cname_suffix_pattern, verification_marker).

import re

# ── Subdomain takeover fingerprints (technique #8) ─────────────────────────────────
# Each entry: (service_name, [cname_suffixes_to_match], optional_http_body_marker).
# A CNAME pointing at one of these suffixes with no corresponding live resource behind
# it is a candidate takeover — the body marker (when set) is an optional extra HTTP
# verification step (fetch the dangling host, check for this "not claimed" string).
# Modeled on the public `can-i-take-over-xyz` reference list; not exhaustive by design
# — covers the ~20 providers most commonly seen in real engagements.
TAKEOVER_SIGNATURES = [
    ("GitHub Pages", ["github.io", "github.map.fastly.net"], "There isn't a GitHub Pages site here"),
    ("Heroku", ["herokuapp.com", "herokudns.com"], "No such app"),
    ("AWS S3", ["s3.amazonaws.com", "s3-website"], "NoSuchBucket"),
    ("Azure", ["azurewebsites.net", "cloudapp.net", "cloudapp.azure.com", "trafficmanager.net"], None),
    ("Netlify", ["netlify.app", "netlify.com"], "Not Found - Request ID"),
    ("Vercel", ["vercel.app", "now.sh"], "DEPLOYMENT_NOT_FOUND"),
    ("Fastly", ["fastly.net"], "Fastly error: unknown domain"),
    ("Shopify", ["myshopify.com"], "Sorry, this shop is currently unavailable"),
    ("Zendesk", ["zendesk.com"], "Help Center Closed"),
    ("Helpjuice", ["helpjuice.com"], "We could not find what you're looking for"),
    ("HelpScout", ["helpscoutdocs.com"], "No settings were found for this company"),
    ("UserVoice", ["uservoice.com"], "This UserVoice subdomain is currently available"),
    ("Surge.sh", ["surge.sh"], "project not found"),
    ("Bitbucket", ["bitbucket.io"], "Repository not found"),
    ("Unbounce", ["unbouncepages.com"], "The requested URL was not found on this server"),
    ("WP Engine", ["wpengine.com"], "The site you were looking for couldn't be found"),
    ("Pantheon", ["pantheonsite.io"], "The gods are wise"),
    ("Ghost", ["ghost.io"], "The thing you were looking for is no longer here"),
    ("Tumblr", ["tumblr.com"], "Whatever you were looking for doesn't currently exist"),
    ("Cargo Collective", ["cargocollective.com"], "404 Not Found"),
    ("Statuspage.io", ["statuspage.io"], "You are being redirected"),
    ("Readme.io", ["readme.io"], "Project doesnt exist... yet!"),
]

# ── SPF / DMARC / DKIM TXT record patterns (folded into technique #4) ─────────────
SPF_PREFIX = "v=spf1"
DMARC_PREFIX = "v=DMARC1"
DKIM_SELECTOR_CANDIDATES = [
    "default", "google", "selector1", "selector2", "s1", "s2", "k1", "k2",
    "mail", "dkim", "smtp", "email",
]

# Weak/permissive SPF mechanisms worth flagging as findings (spoofing risk).
SPF_WEAK_MARKERS = ["+all", "?all", "~all"]  # "-all" (hard fail) is the strict/good one
