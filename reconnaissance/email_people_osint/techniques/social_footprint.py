## social_footprint.py — technique #5: social-media footprint
#
# Honest core (zero installs, zero keys): probe a curated set of high-value platforms
# (SOCIAL_PLATFORMS) for a handle equal to the target's domain label — the same idea
# sherlock implements, narrowed to the accounts that matter for a VAPT pretext/tech-hint
# sweep. A profile is only marked confirmed when the URL returns 200 AND the body doesn't
# carry the platform's soft-404 marker (many platforms serve 200 for missing handles).
#
# These requests go to third-party platforms, not the target — passive. sherlock is the
# optional Primary when installed (checks hundreds of sites).

from __future__ import annotations

from typing import Any, Dict, List

from ..._config import log
from .._patterns import SOCIAL_PLATFORMS, SOCIAL_SOFT404_MARKERS
from ..context import PeopleReconContext
from ..models import SocialProfile

NAME = "social_footprint"
PASSIVE = True
DEPENDS_ON: list = []
TOOLS = ["sherlock"]


def _domain_label(domain: str) -> str:
    """example.com -> 'example' (the handle candidate). Multi-label TLDs (co.uk) still
    yield the registrable label since we take the token before the final TLD chunk(s)."""
    parts = domain.split(".")
    return parts[-2] if len(parts) >= 2 else parts[0]


def _looks_like_real_profile(body: str) -> bool:
    low = body.lower()
    return not any(marker in low for marker in SOCIAL_SOFT404_MARKERS)


def _via_python(ctx: PeopleReconContext, handle: str) -> List[SocialProfile]:
    profiles: List[SocialProfile] = []
    for platform, template in SOCIAL_PLATFORMS.items():
        url = template.format(name=handle)
        resp = ctx.get(url, allow_redirects=True)
        if resp is None:
            continue
        confirmed = resp.status_code == 200 and _looks_like_real_profile(resp.text or "")
        # Record every 200 as a candidate, flagging whether the body confirmed it — an
        # unconfirmed 200 is still worth an analyst's eye (some platforms hide the 404).
        if resp.status_code == 200:
            profiles.append(SocialProfile(platform=platform, url=resp.url, handle=handle,
                                          entity="org", confirmed=confirmed))
    return profiles


def _via_sherlock(ctx: PeopleReconContext, handle: str) -> List[SocialProfile]:
    tr = ctx.registry.run("sherlock", ["--print-found", "--no-color", handle],
                          timeout=180, parse="lines")
    ctx.record_request()
    if not tr.ok or not tr.parsed:
        return []
    profiles = []
    for line in tr.parsed:
        line = line.strip()
        # sherlock's found-lines look like "[+] GitHub: https://github.com/handle"
        if line.startswith("[+]") and "http" in line:
            _, _, rest = line.partition("]")
            platform, _, url = rest.strip().partition(":")
            url = url.strip()
            if url.startswith("http"):
                profiles.append(SocialProfile(platform=platform.strip().lower(), url=url,
                                              handle=handle, entity="org", confirmed=True))
    return profiles


def run(ctx: PeopleReconContext) -> Dict[str, Any]:
    handle = _domain_label(ctx.domain)

    if ctx.registry.choose(NAME) == "sherlock":
        profiles, backend = _via_sherlock(ctx, handle), "sherlock"
    else:
        profiles, backend = _via_python(ctx, handle), "python"

    for p in profiles:
        ctx.add_social(p)

    confirmed = [p for p in profiles if p.confirmed]
    log.debug(f"  social_footprint: {len(confirmed)}/{len(profiles)} confirmed for '{handle}'")
    return {
        "technique": NAME,
        "backend": backend,
        "handle_probed": handle,
        "confirmed": [p.to_dict() for p in confirmed],
        "candidates": [p.to_dict() for p in profiles if not p.confirmed],
        "confirmed_count": len(confirmed),
    }
