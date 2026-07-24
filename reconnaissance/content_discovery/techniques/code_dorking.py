## code_dorking.py — technique #2: GitHub/GitLab/Bitbucket dorking
#
# GitHub's code-search REST API is the primary source and is key-gated (github_api,
# type:"api", env RECON_GITHUB_TOKEN) — skipped gracefully (not an error) when no token
# is configured, the same convention network_infrastructure/exposure_search established
# for Shodan/Censys. gitleaks/trufflehog are documented Alts but scan *local clones*, not
# remote search, so they aren't wired as keyless alternatives here. Matches results
# against attack_surface/_patterns.py's SECRET_PATTERNS (the repo's canonical secret set,
# reused not re-authored). See reconnaissance/tools.md technique 2.

from __future__ import annotations

import re
from typing import Any, Dict, List

from ..._config import RECON_GITHUB_TOKEN, log
from ...models import Finding
from ..context import ContentReconContext
from ..models import Leak

# Reuse the repo's canonical secret regexes rather than defining new ones.
from attack_surface._patterns import SECRET_PATTERNS

NAME = "code_dorking"
PASSIVE = True
DEPENDS_ON: list = []
TOOLS = ["github_api", "gitleaks", "trufflehog"]

GITHUB_CODE_SEARCH_URL = "https://api.github.com/search/code"

# A handful of targeted queries rather than one generic domain search — GitHub's search
# API has a tight secondary rate limit (30 req/min authenticated), so this stays small
# and high-signal rather than exhaustive.
_QUERY_TEMPLATES = [
    '"{domain}" password',
    '"{domain}" api_key',
    '"{domain}" secret',
]


def _github_code_search(ctx: ContentReconContext, query: str) -> List[Dict[str, Any]]:
    """Authenticated GitHub code search. `Accept: application/vnd.github.text-match+json`
    makes the API include matched-line `text_matches` fragments in the response, so we
    can scan for secrets without a second request to fetch the raw file. Returns the raw
    `items` list, or [] on any non-200 (rate-limited, forbidden, or network failure)."""
    resp = ctx.get(
        GITHUB_CODE_SEARCH_URL,
        params={"q": query, "per_page": 10},
        headers={
            "Authorization": f"Bearer {RECON_GITHUB_TOKEN}",
            "Accept": "application/vnd.github.text-match+json",
        },
    )
    if resp is None or resp.status_code != 200:
        if resp is not None:
            log.debug(f"  GitHub code search returned {resp.status_code} for query {query!r}")
        return []
    try:
        return resp.json().get("items", [])
    except ValueError:
        return []


def _redact(snippet: str) -> str:
    if len(snippet) <= 12:
        return "*" * len(snippet)
    return f"{snippet[:6]}…redacted…{snippet[-4:]}"


def scan_snippet_for_secrets(text: str) -> List[Dict[str, str]]:
    """Run SECRET_PATTERNS over a code snippet; return [{"type", "evidence"}, ...]
    with evidence redacted — never the full secret."""
    hits = []
    for pattern, label in SECRET_PATTERNS:
        m = re.search(pattern, text, re.IGNORECASE)
        if m:
            hits.append({"type": label, "evidence": _redact(m.group(0))})
    return hits


def run(ctx: ContentReconContext) -> Dict[str, Any]:
    tool = ctx.registry.choose(NAME)
    if tool != "github_api":
        return {
            "technique": NAME, "found": False,
            "skipped": "no GitHub token configured (RECON_GITHUB_TOKEN) — set one to enable "
                       "code search; gitleaks/trufflehog are local-clone scanners, not remote search",
        }

    items: List[Dict[str, Any]] = []
    leaks: List[Leak] = []
    seen_repos = set()

    for template in _QUERY_TEMPLATES:
        query = template.format(domain=ctx.domain)
        found = _github_code_search(ctx, query)
        items.extend(found)
        for item in found:
            repo = (item.get("repository") or {}).get("full_name", "")
            if repo:
                seen_repos.add(repo)
            html_url = item.get("html_url", "")
            fragments = " ".join(tm.get("fragment", "") for tm in (item.get("text_matches") or []))
            for hit in scan_snippet_for_secrets(fragments):
                leak = Leak(type=hit["type"], source="github", ref=html_url, evidence=hit["evidence"])
                ctx.add_leak(leak)
                leaks.append(leak)
                ctx.add_finding(Finding(
                    technique=NAME, title=f"Possible {hit['type']} leaked on GitHub" + (f" ({repo})" if repo else ""),
                    severity="high", url=html_url, evidence=hit["evidence"],
                ))

    return {
        "technique": NAME,
        "tool_used": tool,
        "queries_run": len(_QUERY_TEMPLATES),
        "repos_hit": len(seen_repos),
        "items_examined": len(items),
        "leaks": [l.to_dict() for l in leaks],
    }
