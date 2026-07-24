## content_bruteforce.py — technique #5: directory & file brute-force
#
# Soft-404 calibration (request a random, near-certainly-nonexistent path first) runs
# regardless of which tool/fallback is used, so wildcard "everything returns 200" hosts
# don't drown the result in false positives. See reconnaissance/tools.md technique 5.

from __future__ import annotations

import concurrent.futures
import uuid
from typing import Any, Dict, List

from ..._config import RECON_CONCURRENCY
from ..._helpers import is_soft_404, response_signature
from ..._wordlists import load_wordlist
from ..context import WebReconContext

NAME = "content_bruteforce"
PASSIVE = False
DEPENDS_ON = ["http_probe"]
TOOLS = ["ffuf", "feroxbuster", "gobuster", "dirsearch"]

INTERESTING_STATUSES = {200, 201, 204, 301, 302, 307, 308, 401, 403}


def _calibrate_baseline(ctx: WebReconContext) -> str:
    probe_path = f"/{uuid.uuid4().hex}-recon-404-check"
    resp = ctx.get(probe_path)
    if resp is None:
        return "unreachable"
    sig = response_signature(resp.status_code, resp.text or "")
    ctx.baseline_404_signature = sig
    return sig


def _python_bruteforce(ctx: WebReconContext, baseline: str) -> List[Dict[str, Any]]:
    words = load_wordlist()
    hits: List[Dict[str, Any]] = []

    def probe(word: str):
        path = word if word.startswith("/") else f"/{word}"
        resp = ctx.get(path)
        if resp is None:
            return None
        sig = response_signature(resp.status_code, resp.text or "")
        if resp.status_code not in INTERESTING_STATUSES:
            return None
        if is_soft_404(baseline, sig):
            return None
        return {"path": path, "status": resp.status_code, "length": len(resp.content), "url": resp.url}

    with concurrent.futures.ThreadPoolExecutor(max_workers=RECON_CONCURRENCY) as pool:
        for hit in pool.map(probe, words):
            if hit:
                hits.append(hit)
    return hits


def run(ctx: WebReconContext) -> Dict[str, Any]:
    result: Dict[str, Any] = {"technique": NAME}
    if not ctx.profile.live:
        result["skipped"] = "host not live"
        return result

    baseline = ctx.baseline_404_signature or _calibrate_baseline(ctx)
    result["baseline_signature"] = baseline

    tool = ctx.registry.choose(NAME)
    tool_hits: List[Dict[str, Any]] = []
    wordlist_path_arg = None
    if tool in ("ffuf", "feroxbuster", "gobuster", "dirsearch"):
        from ..._wordlists import materialize_wordlist_file

        wordlist_path_arg = materialize_wordlist_file()

    if tool == "ffuf" and wordlist_path_arg:
        out_path = ctx.registry.temp_output_path()
        tr = ctx.registry.run(
            tool, ["-u", f"{ctx.target.rstrip('/')}/FUZZ", "-w", wordlist_path_arg,
                   "-mc", "all", "-of", "json", "-o", out_path, "-s"],
            timeout=ctx.http_timeout * 30,
        )
        parsed = ctx.registry.read_and_cleanup_json(out_path)
        if isinstance(parsed, dict):
            for r in parsed.get("results", []):
                if r.get("status") in INTERESTING_STATUSES:
                    tool_hits.append({"path": "/" + r.get("input", {}).get("FUZZ", ""),
                                       "status": r.get("status"), "length": r.get("length"),
                                       "url": r.get("url")})
    elif tool == "feroxbuster" and wordlist_path_arg:
        tr = ctx.registry.run(
            tool, ["-u", ctx.target, "-w", wordlist_path_arg, "--json", "-q", "-n"],
            timeout=ctx.http_timeout * 30, parse="json",
        )
        if tr.ok and isinstance(tr.parsed, list):
            for r in tr.parsed:
                if r.get("type") == "response" and r.get("status") in INTERESTING_STATUSES:
                    tool_hits.append({"path": r.get("path"), "status": r.get("status"),
                                       "length": r.get("content_length"), "url": r.get("url")})
    elif tool == "gobuster" and wordlist_path_arg:
        tr = ctx.registry.run(
            tool, ["dir", "-u", ctx.target, "-w", wordlist_path_arg, "-q", "--no-error"],
            timeout=ctx.http_timeout * 30, parse="lines",
        )
        if tr.ok:
            for line in (tr.parsed or []):
                parts = line.split()
                if parts:
                    tool_hits.append({"path": parts[0], "raw": line})

    python_hits = _python_bruteforce(ctx, baseline) if not tool_hits else []
    all_hits = tool_hits or python_hits

    for hit in all_hits:
        ctx.record_urls([hit.get("url") or hit.get("path", "")], source=NAME)

    result.update({
        "tool_used": tool,
        "hits": all_hits,
        "hit_count": len(all_hits),
    })
    return result
