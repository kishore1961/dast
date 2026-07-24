## _patterns.py
#
# email_people_osint-specific bundled data: the target-owned pages worth scraping for
# people data, email/phone/address extraction regexes, the social-platform profile-URL
# templates social_footprint probes, the email-format templates email_pattern tests, and
# the role keyword sets org_chart classifies against. Mirrors the role _patterns.py plays
# in the other six domains.

from __future__ import annotations

import re

# ── Target-owned pages likely to publish people data (technique: email_harvest,
# employee_enum, contact_discovery all read this via ctx.people_pages()) ─────────────
# Fetched once, cached on the context, shared across the scraping techniques.
PEOPLE_PAGE_PATHS = [
    "/", "/contact", "/contact-us", "/about", "/about-us", "/team", "/our-team",
    "/leadership", "/management", "/people", "/staff", "/company", "/imprint",
]

# ── Extraction regexes ──────────────────────────────────────────────────────────────
# Deliberately conservative: a false email/phone is worse than a miss here (this data
# feeds auth testing + social-engineering scope; noise wastes an analyst's time).
EMAIL_RE = re.compile(
    r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"
)
# mailto: links are the highest-signal source — an author put the address there on purpose.
MAILTO_RE = re.compile(r"mailto:([^\"'?>\s]+)", re.IGNORECASE)

# Phone numbers: international (+CC ...) or grouped national forms. Requires at least 7
# digits total so short numeric strings (years, IDs) don't match.
PHONE_RE = re.compile(
    r"(?<![\w.])(?:\+?\d{1,3}[\s.\-]?)?(?:\(\d{1,4}\)[\s.\-]?)?\d{2,4}(?:[\s.\-]\d{2,4}){2,4}(?![\w.])"
)

# JSON-LD Person blocks (schema.org) — structured, high-confidence employee data when a
# site publishes it. Captures the whole object so employee_enum can pull name+role.
JSONLD_PERSON_RE = re.compile(
    r'\{[^{}]*"@type"\s*:\s*"Person"[^{}]*\}', re.IGNORECASE | re.DOTALL
)
JSONLD_NAME_RE = re.compile(r'"name"\s*:\s*"([^"]+)"', re.IGNORECASE)
JSONLD_ROLE_RE = re.compile(r'"jobTitle"\s*:\s*"([^"]+)"', re.IGNORECASE)

# A "Name — Title" / "Name, Title" visible-text heuristic for team pages without JSON-LD.
# Two or three capitalised name tokens followed by a separator and a role phrase.
NAME_TITLE_RE = re.compile(
    r"\b([A-Z][a-z]+(?:\s+[A-Z]\.?)?\s+[A-Z][a-z]+)\s*[–—,\-:|]\s*"
    r"([A-Z][A-Za-z/ &]{2,40})"
)

# ── Social-platform profile-URL templates (technique: social_footprint) ─────────────
# {name} is the org/domain label. A 200 (and not the platform's soft-404) means the
# handle exists. Keyless — this is what sherlock does, just a curated high-value subset.
SOCIAL_PLATFORMS = {
    "github": "https://github.com/{name}",
    "twitter": "https://twitter.com/{name}",
    "instagram": "https://www.instagram.com/{name}/",
    "facebook": "https://www.facebook.com/{name}",
    "youtube": "https://www.youtube.com/@{name}",
    "linkedin": "https://www.linkedin.com/company/{name}",
    "gitlab": "https://gitlab.com/{name}",
    "medium": "https://medium.com/@{name}",
}
# Substrings that, if present in a 200 response body, mean "no such profile" (the
# platform served a soft-404 / generic landing page rather than a real account).
SOCIAL_SOFT404_MARKERS = (
    "page not found", "doesn't exist", "content isn't available",
    "sorry, this page", "user not found", "couldn't find this account",
)

# ── Email-format templates (technique: email_pattern) ───────────────────────────────
# Tested against (known name, observed local-part) pairs to infer the org's rule, then
# used to GENERATE addresses for employees we have a name but no email for. `first`/`last`
# are lowercased name parts; `f`/`l` are their initials.
EMAIL_FORMAT_TEMPLATES = [
    "{first}.{last}",
    "{first}_{last}",
    "{first}{last}",
    "{f}{last}",
    "{f}.{last}",
    "{first}{l}",
    "{last}{f}",
    "{last}.{first}",
    "{first}",
    "{last}",
    "{f}{l}",
]

# ── Role keyword sets (technique: org_chart) ────────────────────────────────────────
# A role title is classified into the first category whose keywords it matches. The
# high-value categories (executive, it_security, finance) are the realistic phishing /
# pretext targets a VAPT engagement cares about.
ROLE_KEYWORDS = {
    "executive": ["ceo", "cto", "cfo", "coo", "ciso", "chief", "president", "founder",
                  "owner", "partner", "managing director", "vp", "vice president"],
    "it_security": ["security", "infosec", "ciso", "soc", "devops", "sysadmin",
                    "system administrator", "network", "it manager", "it admin",
                    "infrastructure", "engineer", "developer", "sre"],
    "finance": ["finance", "accounting", "accountant", "controller", "treasurer",
                "payroll", "billing", "procurement"],
    "hr": ["human resources", "hr", "people ops", "recruit", "talent"],
    "support": ["support", "help desk", "helpdesk", "customer success", "service desk"],
}
