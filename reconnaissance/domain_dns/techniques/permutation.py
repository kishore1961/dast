## permutation.py — technique #3: permutation / altdns-style mutation
#
# Depends on subdomain_enum_passive for seed names to mutate — finds sibling
# environments next to an already-known host (e.g. "app.target.com" known ->
# "dev-app.target.com" tried). See reconnaissance/tools.md technique 3.

from __future__ import annotations

import concurrent.futures
from typing import Any, Dict, List

from ..._config import RECON_CONCURRENCY
from ..context import DnsReconContext

NAME = "permutation"
PASSIVE = False
DEPENDS_ON = ["subdomain_enum_passive"]
TOOLS = ["altdns", "dnsgen", "gotator"]

MUTATION_AFFIXES = [
    "dev", "staging", "stage", "test", "old", "new", "v2", "internal",
    "backup", "uat", "beta", "demo", "sandbox", "preprod", "qa",
]
MAX_SEEDS = 20  # only mutate this many seed names to keep query volume bounded
MAX_CANDIDATES = 400


def _is_wildcard_match(ips: List[str], baseline: List[str]) -> bool:
    return bool(baseline) and sorted(ips) == baseline


def _generate_candidates(seed_names: List[str], root_domain: str) -> List[str]:
    candidates: set = set()
    for seed in seed_names[:MAX_SEEDS]:
        label = seed[: -(len(root_domain) + 1)] if seed.endswith(root_domain) else seed
        if not label:
            continue
        first_part = label.split(".")[0]
        for affix in MUTATION_AFFIXES:
            candidates.add(f"{affix}-{first_part}.{root_domain}")
            candidates.add(f"{first_part}-{affix}.{root_domain}")
            candidates.add(f"{affix}.{label}.{root_domain}")
            if len(candidates) >= MAX_CANDIDATES:
                return sorted(candidates)
    return sorted(candidates)


def _python_permute_and_resolve(ctx: DnsReconContext, seed_names: List[str]) -> List[Dict[str, Any]]:
    candidates = _generate_candidates(seed_names, ctx.target)
    hits: List[Dict[str, Any]] = []

    def probe(candidate: str):
        ips = ctx.resolve(candidate, "A")
        if not ips or _is_wildcard_match(ips, ctx.wildcard_baseline):
            return None
        return {"name": candidate, "ips": ips}

    with concurrent.futures.ThreadPoolExecutor(max_workers=RECON_CONCURRENCY) as pool:
        for hit in pool.map(probe, candidates):
            if hit:
                hits.append(hit)
    return hits, len(candidates)


def run(ctx: DnsReconContext) -> Dict[str, Any]:
    seed_names = ctx.get_subdomain_names()
    if not seed_names:
        return {"technique": NAME, "skipped": "no seed subdomains from subdomain_enum_passive"}

    # altdns/dnsgen/gotator each need a subprocess-generated candidate list plus a
    # separate resolution step; not wired to a specific CLI syntax here — the Python
    # generator below is the always-available path and covers the same technique.
    hits, candidate_count = _python_permute_and_resolve(ctx, seed_names)

    for hit in hits:
        ctx.add_subdomain(hit["name"], source="permutation", ips=hit["ips"], resolved=True)

    return {
        "technique": NAME,
        "tool_used": None,
        "seed_count": len(seed_names),
        "candidates_tried": candidate_count,
        "hits": hits,
        "hit_count": len(hits),
    }
