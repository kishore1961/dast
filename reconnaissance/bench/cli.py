## cli.py
#
# `python -m reconnaissance.bench ...` — see reconnaissance/bench/README.md.

from __future__ import annotations

import argparse
import sys
import webbrowser
from pathlib import Path
from typing import List, Optional

from .runner import REPO_ROOT, run_benchmark
from .targets import DEFAULT_TARGETS


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m reconnaissance.bench",
        description="Run reconnaissance.web_application recon against multiple sites in "
                    "parallel and generate a comparison HTML report. Not part of `pytest` — "
                    "this hits real networks and takes minutes. See reconnaissance/bench/README.md.",
    )
    parser.add_argument(
        "--targets", type=str, default=None,
        help="Comma-separated site names to run (default: all 10 in targets.DEFAULT_TARGETS). "
             f"Available: {', '.join(t.name for t in DEFAULT_TARGETS)}",
    )
    parser.add_argument("--site-workers", type=int, default=3,
                         help="Sites to run in parallel (default: 3).")
    parser.add_argument("--concurrency", type=int, default=None,
                         help="Techniques-per-layer concurrency per site (default: RECON_CONCURRENCY env).")
    parser.add_argument("--site-timeout", type=float, default=240.0,
                         help="Hard wall-clock budget per site in seconds (default: 240).")
    parser.add_argument("--out-dir", type=str, default="recon_output",
                         help="Output directory, relative to repo root (default: recon_output).")
    parser.add_argument("--only-passive", action="store_true",
                         help="Force every target to passive mode, not just the real-company ones.")
    parser.add_argument("--open", action="store_true",
                         help="Open the generated index.html in a browser when done.")
    return parser


def _select_targets(names: Optional[str]) -> List:
    if not names:
        return DEFAULT_TARGETS
    wanted = {n.strip() for n in names.split(",") if n.strip()}
    selected = [t for t in DEFAULT_TARGETS if t.name in wanted]
    missing = wanted - {t.name for t in selected}
    if missing:
        print(f"[!] Unknown target name(s), skipping: {', '.join(sorted(missing))}", file=sys.stderr)
    return selected


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    targets = _select_targets(args.targets)
    if not targets:
        parser.error("no valid targets selected")

    print(f"[*] Running recon against {len(targets)} sites, {args.site_workers} in parallel...")
    summary = run_benchmark(
        targets=targets,
        site_workers=args.site_workers,
        concurrency=args.concurrency,
        site_timeout=args.site_timeout,
        out_dir=args.out_dir,
        only_passive=args.only_passive,
    )

    for site in summary["sites"]:
        print(f"  {site['name']:32} {site['status']:12} "
              f"findings={sum(site['findings_by_severity'].values())} "
              f"techniques={site['techniques_run']}/{site['techniques_run'] + site['techniques_failed']} "
              f"requests={site['request_count']} {round(site['duration_seconds'], 1)}s")

    index_path = Path(REPO_ROOT) / args.out_dir / "index.html"
    print(f"\n[+] Report: {index_path}")

    if args.open:
        webbrowser.open(index_path.as_uri())

    return 0


if __name__ == "__main__":
    sys.exit(main())
