## targets.py
#
# The curated 10-site default target list for the multi-site benchmark harness (see
# reconnaissance/bench/runner.py). Mixes legally-safe test targets (built or explicitly
# blessed for security-tool testing — full active technique suite allowed) with a few
# real company sites (forced --only-passive: after the http_probe/wellknown/
# tech_fingerprint fix, this sends exactly one HTTP request total per real-company
# target — see reconnaissance/web_application/README.md's Passive vs Active section).
#
# Do not add other real, unauthorized production targets to this list without setting
# force_passive=True (or better, getting explicit authorization first) — see
# reconnaissance/README.md's "Scope, authorization & legal notice" section.

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class BenchTarget:
    name: str
    url: str
    category: str  # "test_target" | "real_company_passive"
    force_passive: bool
    note: str


DEFAULT_TARGETS = [
    BenchTarget(
        name="testfire.net", url="http://testfire.net/", category="test_target",
        force_passive=False,
        note="IBM AltoroMutual — intentionally vulnerable demo bank, this repo's canonical target",
    ),
    BenchTarget(
        name="testphp.vulnweb.com", url="http://testphp.vulnweb.com/", category="test_target",
        force_passive=False,
        note="Acunetix's intentionally vulnerable PHP test site",
    ),
    BenchTarget(
        name="zero.webappsecurity.com", url="http://zero.webappsecurity.com/", category="test_target",
        force_passive=False,
        note="Mentormate's intentionally vulnerable demo bank",
    ),
    BenchTarget(
        name="public-firing-range.appspot.com", url="https://public-firing-range.appspot.com/",
        category="test_target", force_passive=False,
        note="Google's test range, built explicitly for automated scanner testing",
    ),
    BenchTarget(
        name="xss-game.appspot.com", url="https://xss-game.appspot.com/", category="test_target",
        force_passive=False,
        note="Google's XSS game — intentionally vulnerable, safe to scan",
    ),
    BenchTarget(
        name="httpbin.org", url="https://httpbin.org/", category="test_target",
        force_passive=False,
        note="HTTP testing sandbox, explicitly tolerant of tooling",
    ),
    BenchTarget(
        name="example.com", url="https://example.com/", category="test_target",
        force_passive=False,
        note="IANA reserved domain, static — a negative-control baseline (expect near-zero findings)",
    ),
    BenchTarget(
        name="salesforce.com", url="https://www.salesforce.com/", category="real_company_passive",
        force_passive=True,
        note="Real company (user's example target) — forced passive, no authorization to test actively",
    ),
    BenchTarget(
        name="wikipedia.org", url="https://www.wikipedia.org/", category="real_company_passive",
        force_passive=True,
        note="Real, high-traffic nonprofit — forced passive",
    ),
    BenchTarget(
        name="github.com", url="https://github.com/", category="real_company_passive",
        force_passive=True,
        note="Real company, different stack — forced passive",
    ),
]
