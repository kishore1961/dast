## cli.py
#
# `python -m reconnaissance.web_application ...` — see __main__.py and
# reconnaissance/web_application/README.md's "Architecture & how to run" section.

from __future__ import annotations

import argparse
import json
import sys
from typing import List, Optional

from .. import _config
from .orchestrator import _TECHNIQUE_MODULE_NAMES, run_web_recon


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m reconnaissance.web_application",
        description="Web-application reconnaissance: live-host probing, tech fingerprinting, "
                    "crawling, brute-forcing, param/API/JS discovery, and more. See "
                    "reconnaissance/web_application/README.md.",
    )
    parser.add_argument(
        "--target", action="append", dest="targets", default=[],
        help="Target URL (repeatable). At least one --target or --hosts is required.",
    )
    parser.add_argument(
        "--hosts", type=str, default=None,
        help="Comma-separated list of target URLs (alternative to repeating --target).",
    )
    parser.add_argument(
        "--techniques", type=str, default=None,
        help=f"Comma-separated technique names to run (default: all). Choices: {', '.join(_TECHNIQUE_MODULE_NAMES)}",
    )
    parser.add_argument(
        "--only-passive", action="store_true",
        help="Run only passive techniques — zero requests sent to the target.",
    )
    parser.add_argument(
        "--concurrency", type=int, default=None,
        help=f"Max concurrent techniques per layer (default: RECON_CONCURRENCY env, currently {_config.RECON_CONCURRENCY}).",
    )
    parser.add_argument(
        "--http-timeout", type=float, default=None,
        help=f"Per-request timeout in seconds (default: RECON_HTTP_TIMEOUT env, currently {_config.RECON_HTTP_TIMEOUT}).",
    )
    parser.add_argument(
        "--print-json", action="store_true",
        help="Print the consolidated result JSON to stdout in addition to writing it to Output/.",
    )
    return parser


def _collect_targets(args: argparse.Namespace) -> List[str]:
    targets = list(args.targets)
    if args.hosts:
        targets.extend(h.strip() for h in args.hosts.split(",") if h.strip())
    return targets


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    targets = _collect_targets(args)
    if not targets:
        parser.error("at least one --target or --hosts is required")

    techniques = [t.strip() for t in args.techniques.split(",") if t.strip()] if args.techniques else None

    results = run_web_recon(
        targets=targets,
        techniques=techniques,
        only_passive=args.only_passive,
        concurrency=args.concurrency,
        http_timeout=args.http_timeout,
    )

    for result in results:
        print(f"[+] {result.target}: {len(result.techniques_run)} techniques run, "
              f"{len(result.techniques_failed)} failed, {len(result.all_findings)} findings, "
              f"{result.request_count} requests sent")
        if result.techniques_failed:
            for name, err in result.techniques_failed.items():
                print(f"    ✗ {name}: {err}")
        if args.print_json:
            print(json.dumps(result.to_dict(), indent=2, default=str))

    return 0


if __name__ == "__main__":
    sys.exit(main())
