## runner.py
#
# Runs reconnaissance.web_application.orchestrator.run_web_recon() against multiple
# targets in parallel and writes a comparison-friendly copy of results to recon_output/
# (see reconnaissance/bench/README.md and the plan this was built from). The existing,
# already-tested Output/<host>/recon/web_application/ location is untouched — this is
# an additive, portable view on top of it.

from __future__ import annotations

import concurrent.futures
import json
import os
import shutil
import subprocess
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

import requests

from scan.layout import slugify, utc_now_iso, write_json_atomic

from .. import _config
from ..web_application.orchestrator import run_web_recon
from .targets import BenchTarget, DEFAULT_TARGETS

REPO_ROOT = Path(__file__).resolve().parents[2]


@dataclass
class SiteSummary:
    name: str
    url: str
    host: str
    category: str
    effective_passive: bool
    status: str = "pending"  # "ok" | "unreachable" | "timeout" | "error"
    error: Optional[str] = None
    live: bool = False
    http_status: Optional[int] = None
    title: str = ""
    tech: List[str] = field(default_factory=list)
    findings_by_severity: Dict[str, int] = field(default_factory=dict)
    techniques_run: int = 0
    techniques_failed: int = 0
    waf: Optional[str] = None
    request_count: int = 0
    duration_seconds: float = 0.0
    screenshot_available: bool = False
    report_path: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _preflight(url: str, timeout: float = 8.0) -> bool:
    """A single short-timeout GET so an unreachable target fails fast with a clear
    status instead of every one of the 17 techniques individually timing out."""
    try:
        requests.get(url, timeout=timeout, verify=False,
                     headers={"User-Agent": _config.RECON_USER_AGENT})
        return True
    except requests.RequestException:
        return False


def _git_commit() -> Optional[str]:
    try:
        proc = subprocess.run(
            ["git", "rev-parse", "--short", "HEAD"], cwd=str(REPO_ROOT),
            capture_output=True, text=True, timeout=5,
        )
        return proc.stdout.strip() if proc.returncode == 0 else None
    except Exception:
        return None


def _run_recon_with_timeout(target_url: str, only_passive: bool, concurrency: int, timeout: float):
    """Enforces a hard wall-clock budget on run_web_recon() for one target.

    Python cannot forcibly kill a running thread, so on timeout this stops *waiting*
    for the site (letting the benchmark move on and report promptly) — but the
    underlying recon call keeps running in the background until it finishes on its own
    and still writes its normal Output/<host>/recon/ files, just later than reported
    here. Deliberately not using a `with`-block executor: that would block on shutdown
    until the straggler thread finishes, defeating the point of the timeout.
    """
    pool = concurrent.futures.ThreadPoolExecutor(max_workers=1)
    future = pool.submit(run_web_recon, [target_url], None, only_passive, concurrency)
    return future.result(timeout=timeout)


def _run_one_site(target: BenchTarget, out_dir: Path, concurrency: int, site_timeout: float) -> SiteSummary:
    start = time.monotonic()
    summary = SiteSummary(
        name=target.name, url=target.url, host="", category=target.category,
        effective_passive=target.force_passive,
    )

    if not _preflight(target.url):
        summary.status = "unreachable"
        summary.duration_seconds = time.monotonic() - start
        return summary

    try:
        results = _run_recon_with_timeout(target.url, target.force_passive, concurrency, site_timeout)
    except concurrent.futures.TimeoutError:
        summary.status = "timeout"
        summary.duration_seconds = time.monotonic() - start
        return summary
    except Exception as e:
        summary.status = "error"
        summary.error = str(e)
        summary.duration_seconds = time.monotonic() - start
        return summary

    summary.duration_seconds = time.monotonic() - start
    if not results:
        summary.status = "error"
        summary.error = "run_web_recon returned no results"
        return summary

    result = results[0]
    host_profile = result.hosts[0] if result.hosts else None
    summary.host = host_profile.host if host_profile else ""
    summary.status = "ok"
    summary.live = bool(host_profile and host_profile.live)
    summary.http_status = host_profile.status if host_profile else None
    summary.title = host_profile.title if host_profile else ""
    summary.tech = sorted({t.name for t in host_profile.tech}) if host_profile else []
    summary.waf = host_profile.waf if host_profile else None
    summary.techniques_run = len(result.techniques_run)
    summary.techniques_failed = len(result.techniques_failed)
    summary.request_count = getattr(result, "request_count", 0)

    severity_counts: Dict[str, int] = {}
    for f in (host_profile.findings if host_profile else []):
        severity_counts[f.severity] = severity_counts.get(f.severity, 0) + 1
    summary.findings_by_severity = severity_counts

    # Copy the consolidated result + screenshot into recon_output/<host>/ and render
    # report.html there, so recon_output/ is self-contained (doesn't depend on Output/
    # still existing) — see the plan's Deliverable 3.
    site_out_dir = out_dir / (summary.host or slugify(target.name))
    site_out_dir.mkdir(parents=True, exist_ok=True)

    consolidated_src = Path(_config.output_dir_for(target.url)) / "web_application.json"
    result_dict: Dict[str, Any] = {}
    if consolidated_src.is_file():
        shutil.copyfile(consolidated_src, site_out_dir / "web_application.json")
        with open(consolidated_src, "r", encoding="utf-8") as f:
            result_dict = json.load(f)

    if host_profile and host_profile.screenshot_path and os.path.isfile(host_profile.screenshot_path):
        shutil.copyfile(host_profile.screenshot_path, site_out_dir / "screenshot.png")
        summary.screenshot_available = True

    from .html_report import render_site_report
    report_html = render_site_report(
        result_dict, summary, "screenshot.png" if summary.screenshot_available else None,
    )
    (site_out_dir / "report.html").write_text(report_html, encoding="utf-8")
    summary.report_path = f"{site_out_dir.name}/report.html"

    return summary


def run_benchmark(
    targets: Optional[List[BenchTarget]] = None,
    site_workers: int = 3,
    concurrency: Optional[int] = None,
    site_timeout: float = 240.0,
    out_dir: str = "recon_output",
    only_passive: bool = False,
) -> Dict[str, Any]:
    """Run web_application recon against multiple targets in parallel. Writes
    <out_dir>/index.html (comparison dashboard), <out_dir>/run_summary.json, and
    <out_dir>/<host>/{web_application.json,report.html,screenshot.png} per site.
    Returns the run_summary dict. See reconnaissance/bench/README.md.
    """
    targets = list(targets or DEFAULT_TARGETS)
    if only_passive:
        targets = [BenchTarget(t.name, t.url, t.category, True, t.note) for t in targets]
    concurrency = concurrency or _config.RECON_CONCURRENCY

    out_path = REPO_ROOT / out_dir
    out_path.mkdir(parents=True, exist_ok=True)

    started_at = utc_now_iso()
    start = time.monotonic()
    summaries: List[SiteSummary] = []

    with concurrent.futures.ThreadPoolExecutor(max_workers=site_workers) as pool:
        future_to_target = {
            pool.submit(_run_one_site, t, out_path, concurrency, site_timeout): t
            for t in targets
        }
        for future in concurrent.futures.as_completed(future_to_target):
            target = future_to_target[future]
            try:
                summaries.append(future.result())
            except Exception as e:
                summaries.append(SiteSummary(
                    name=target.name, url=target.url, host="", category=target.category,
                    effective_passive=target.force_passive, status="error", error=str(e),
                ))
            _config.log.info(f"[bench] {summaries[-1].name}: {summaries[-1].status}")

    total_duration = time.monotonic() - start
    run_meta = {
        "started_at": started_at,
        "total_duration_seconds": round(total_duration, 2),
        "target_count": len(targets),
        "site_workers": site_workers,
        "git_commit": _git_commit(),
    }

    from .html_report import render_index_html
    index_html = render_index_html(summaries, run_meta)
    (out_path / "index.html").write_text(index_html, encoding="utf-8")

    run_summary = {"run": run_meta, "sites": [s.to_dict() for s in summaries]}
    write_json_atomic(out_path / "run_summary.json", run_summary)

    return run_summary
