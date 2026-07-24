## breach_lookup.py — technique #4: breach / credential-exposure check
#
# Runs after email_harvest (DEPENDS_ON) — it checks the harvested @domain addresses
# against a breach corpus to ASSESS password-reuse / credential-stuffing risk. It never
# uses leaked credentials (that would be exploitation; see README caution).
#
# HONEST LIMITATION: there is no keyless email->breach corpus. HaveIBeenPwned's account
# API requires a paid key; dehashed requires paid credentials. So this technique is
# API-gated exactly like network_infrastructure/exposure_search's Shodan/Censys path: with
# a key it does the real lookup, without one it reports cleanly that it was skipped and why
# (NOT a fake "0 breaches found", which would be a dishonest all-clear). The keyless
# deliverable is the checklist of which addresses SHOULD be checked once a key is present.

from __future__ import annotations

import time
from typing import Any, Dict, List

from ..._config import RECON_HIBP_API_KEY, RECON_USER_AGENT, log
from ..context import PeopleReconContext
from ..models import BreachRecord, Finding

NAME = "breach_lookup"
PASSIVE = True
DEPENDS_ON = ["email_harvest"]
TOOLS = ["hibp_api", "dehashed_api"]

_HIBP_URL = "https://haveibeenpwned.com/api/v3/breachedaccount/{account}"


def _via_hibp(ctx: PeopleReconContext, emails: List[str]) -> List[BreachRecord]:
    """HIBP v3 breachedaccount. Honors its 1-request-per-1.5s rate limit; a 404 means
    'not found in any breach' (good news), 200 returns the breach list."""
    records: List[BreachRecord] = []
    headers = {"hibp-api-key": RECON_HIBP_API_KEY, "User-Agent": RECON_USER_AGENT}
    for email in emails:
        resp = ctx.get(
            _HIBP_URL.format(account=email),
            headers=headers, params={"truncateResponse": "false"},
        )
        time.sleep(1.6)  # HIBP rate limit — be a good citizen, avoid 429s
        if resp is None:
            continue
        if resp.status_code == 404:
            continue  # clean — not in any breach
        if resp.status_code != 200:
            log.debug(f"  HIBP lookup for {email} returned {resp.status_code}")
            continue
        try:
            breaches = resp.json()
        except ValueError:
            continue
        for b in breaches:
            records.append(BreachRecord(
                email=email,
                breach=b.get("Name", ""),
                source="hibp",
                data_classes=b.get("DataClasses", []),
                breach_date=b.get("BreachDate", ""),
            ))
    return records


def run(ctx: PeopleReconContext) -> Dict[str, Any]:
    # Only real, observed @domain addresses — checking generated guesses against a breach
    # corpus is noise (they mostly won't exist).
    emails = [e.address for e in ctx.profile.emails
              if not e.generated and e.address.endswith("@" + ctx.domain)]

    tool = ctx.registry.choose(NAME)
    if not tool:
        # Keyless: honest skip + the actionable checklist.
        return {
            "technique": NAME,
            "backend": "none",
            "checked": 0,
            "to_check": emails,
            "note": "No breach-corpus API key set (RECON_HIBP_API_KEY / dehashed). "
                    "Set one to enable email->breach lookups; the addresses in 'to_check' "
                    "are what would be queried. This is NOT an all-clear.",
        }

    if tool == "hibp_api":
        records = _via_hibp(ctx, emails)
        backend = "hibp"
    else:
        # dehashed_api is documented but its query shape needs paid creds we don't hardcode
        # here; treat an available-but-unimplemented alt as a clean skip rather than a crash.
        return {
            "technique": NAME, "backend": tool, "checked": 0, "to_check": emails,
            "note": f"{tool} is registered but only hibp_api is wired for lookups; skipped.",
        }

    for rec in records:
        ctx.add_breach(rec)

    exposed_accounts = sorted({r.email for r in records})
    if exposed_accounts:
        ctx.add_finding(Finding(
            technique=NAME,
            title="Organization emails found in breach corpora",
            severity="medium",
            evidence=f"{len(exposed_accounts)} address(es) across {len(records)} breach record(s)",
            detail={"accounts": exposed_accounts},
        ))

    return {
        "technique": NAME,
        "backend": backend,
        "checked": len(emails),
        "exposed_accounts": exposed_accounts,
        "breach_count": len(records),
        "breaches": [r.to_dict() for r in records],
    }
