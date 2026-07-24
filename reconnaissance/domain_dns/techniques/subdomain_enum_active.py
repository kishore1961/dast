## subdomain_enum_active.py — technique #2: subdomain enum (brute-force)
#
# Depends on wildcard_detect for the calibration baseline (ctx.wildcard_baseline) —
# a candidate that resolves to exactly the wildcard's IP set is a false positive, not
# a real subdomain. See reconnaissance/tools.md technique 2.

from __future__ import annotations

import concurrent.futures
from typing import Any, Dict, List

from ..._config import RECON_CONCURRENCY
from ..._wordlists import load_wordlist
from ..context import DnsReconContext

NAME = "subdomain_enum_active"
PASSIVE = False
DEPENDS_ON = ["wildcard_detect"]
TOOLS = ["puredns", "amass", "gobuster"]


def _is_wildcard_match(ips: List[str], baseline: List[str]) -> bool:
    return bool(baseline) and sorted(ips) == baseline


def _python_bruteforce(ctx: DnsReconContext) -> List[Dict[str, Any]]:
    words = load_wordlist("subdomains-lite.txt", subdir="domain_dns")
    hits: List[Dict[str, Any]] = []

    def probe(word: str):
        candidate = f"{word}.{ctx.target}"
        ips = ctx.resolve(candidate, "A")
        if not ips or _is_wildcard_match(ips, ctx.wildcard_baseline):
            return None
        return {"name": candidate, "ips": ips}

    with concurrent.futures.ThreadPoolExecutor(max_workers=RECON_CONCURRENCY) as pool:
        for hit in pool.map(probe, words):
            if hit:
                hits.append(hit)
    return hits


def run(ctx: DnsReconContext) -> Dict[str, Any]:
    tool = ctx.registry.choose(NAME)
    tool_hits: List[Dict[str, Any]] = []

    if tool == "puredns":
        from ..._wordlists import materialize_wordlist_file

        wordlist_path = materialize_wordlist_file("subdomains-lite.txt", subdir="domain_dns")
        tr = ctx.registry.run(
            tool, ["bruteforce", wordlist_path, ctx.target], timeout=120, parse="lines",
        )
        if tr.ok:
            for line in (tr.parsed or []):
                name = line.strip().rstrip(".")
                if name:
                    tool_hits.append({"name": name, "ips": []})

    hits = tool_hits if tool_hits else _python_bruteforce(ctx)

    for hit in hits:
        ctx.add_subdomain(hit["name"], source="bruteforce", ips=hit.get("ips", []), resolved=True)

    return {
        "technique": NAME,
        "tool_used": tool,
        "wordlist_size": len(load_wordlist("subdomains-lite.txt", subdir="domain_dns")),
        "wildcard_baseline": ctx.wildcard_baseline,
        "hits": hits,
        "hit_count": len(hits),
    }
