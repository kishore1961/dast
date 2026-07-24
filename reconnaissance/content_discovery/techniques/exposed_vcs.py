## exposed_vcs.py — technique #7: source-repo / config leaks (.git, .env, ...)
#
# ACTIVE — the one technique that probes the target's own paths directly (so it enforces
# ctx.scope.guard()). Fetches each entry in _patterns.EXPOSED_VCS_PATHS against the target
# root and, crucially, *validates content* against _patterns.VCS_CONTENT_VALIDATORS before
# flagging — a `.git/HEAD` that returns 200 with an HTML SPA catch-all is not an exposure,
# a 200 that returns a real `ref: refs/heads/...` is. Detection only: a confirmed exposure
# is a high-severity Finding, but this never *dumps* the repo (git-dumper is a documented
# Alt for that, and dumping is exploitation, not recon). See reconnaissance/tools.md
# technique 7.

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

from ..._config import log
from ...models import Finding
from .._patterns import EXPOSED_VCS_PATHS, VCS_CONTENT_VALIDATORS
from ..context import ContentReconContext
from ..models import VcsExposure

NAME = "exposed_vcs"
PASSIVE = False  # probes the target directly — skipped under --only-passive
DEPENDS_ON: list = []
TOOLS = ["git_dumper"]

# A soft-404 / SPA catch-all answers 200 with an HTML shell for *every* path. The kinds
# with no explicit VCS_CONTENT_VALIDATORS entry (hg/bzr/config/backup) point at
# config/archive/SQL artifacts — .hg/requires, .bzr/README, *.bak, *.sql, *.zip,
# .htpasswd — which are never HTML documents, so an HTML body (or an explicit not-found
# phrase) is the catch-all, not a real exposure.
_HTML_MARKER_RE = re.compile(r"<!doctype html|<html[\s>]|<head[\s>]|<body[\s>]|<script[\s>]", re.IGNORECASE)
_SOFT_404_RE = re.compile(r"\b(?:404|not found|page (?:not|could not) be found)\b", re.IGNORECASE)


def _target_base(ctx: ContentReconContext) -> str:
    """Normalize the target to a scheme://host base for path probing."""
    t = ctx.target
    return t if "://" in t else f"https://{ctx.domain}"


def _looks_like_html_or_error(body: str) -> bool:
    """A soft-404 / SPA catch-all page: an HTML shell, or an explicit not-found phrase."""
    head = body[:4096]
    return bool(_HTML_MARKER_RE.search(head)) or bool(_SOFT_404_RE.search(head[:512]))


def _validate(kind: str, body: str, content_type: str = "") -> bool:
    """True if the fetched body is the real exposed artifact, not a soft-404 / SPA
    catch-all that returns 200 for every path.

    Kinds with an explicit validator (git/svn/env/ds_store) must match it. Kinds without
    one (hg/bzr/config/backup) point at config/archive/SQL files that are never HTML, so a
    non-empty, non-HTML body — with a non-HTML Content-Type when the server sends one — is
    treated as confirmed while the HTML catch-all is rejected."""
    validator = VCS_CONTENT_VALIDATORS.get(kind)
    if validator is not None:
        return bool(validator.search(body))
    if not body.strip():
        return False
    if "html" in content_type.lower():
        return False
    return not _looks_like_html_or_error(body)


def _probe_path(ctx: ContentReconContext, base: str, path: str, kind: str) -> Optional[VcsExposure]:
    """Fetch base+path (scope-guarded), validate, and return a confirmed VcsExposure or None."""
    url = base + path
    if not ctx.scope.guard(url):
        return None
    resp = ctx.get(url)
    if resp is None or resp.status_code != 200:
        return None
    content_type = resp.headers.get("Content-Type", "")
    confirmed = _validate(kind, resp.text[:4096], content_type)
    return VcsExposure(url=url, kind=kind, confirmed=confirmed) if confirmed else None


def run(ctx: ContentReconContext) -> Dict[str, Any]:
    base = _target_base(ctx)
    exposures: List[VcsExposure] = []

    for path, kind in EXPOSED_VCS_PATHS:
        try:
            exposure = _probe_path(ctx, base, path, kind)
        except Exception as e:
            log.debug(f"  exposed_vcs probe {path} raised: {e}")
            exposure = None
        if exposure:
            ctx.add_vcs_exposure(exposure)
            exposures.append(exposure)
            ctx.add_finding(Finding(
                technique=NAME, title=f"Exposed {exposure.kind}: {path}",
                severity="high", url=exposure.url,
                evidence="content-validated (not a soft-404)",
            ))

    return {
        "technique": NAME,
        "base": base,
        "paths_probed": len(EXPOSED_VCS_PATHS),
        "exposures": [e.to_dict() for e in exposures],
    }
