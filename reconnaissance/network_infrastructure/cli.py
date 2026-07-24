## cli.py
#
# `python -m reconnaissance.network_infrastructure ...` — see
# reconnaissance/network_infrastructure/README.md's "Architecture & how to run" section.

from __future__ import annotations

import argparse
import json
import sys
from typing import List, Optional

from .. import _config
from .orchestrator import _TECHNIQUE_MODULE_NAMES, run_network_recon


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m reconnaissance.network_infrastructure",
        description="Network & infrastructure reconnaissance: ASN/IP resolution, TCP/UDP "
                    "port scanning, service/OS fingerprinting, traceroute, CDN/WAF/cloud "
                    "detection, firewall filtering profile, TLS summary (delegated to "
                    "certificates_identity), Shodan/Censys passive lookups. See "
                    "reconnaissance/network_infrastructure/README.md.",
    )
    parser.add_argument(
        "--target", action="append", dest="targets", default=[],
        help="Target host or IP (repeatable), e.g. testfire.net. At least one --target "
             "or --hosts is required.",
    )
    parser.add_argument(
        "--hosts", type=str, default=None,
        help="Comma-separated list of target hosts/IPs (alternative to repeating --target).",
    )
    parser.add_argument(
        "--techniques", type=str, default=None,
        help=f"Comma-separated technique names to run (default: all). Choices: {', '.join(_TECHNIQUE_MODULE_NAMES)}",
    )
    parser.add_argument(
        "--only-passive", action="store_true",
        help="Run only passive techniques (ASN lookup, CDN/cloud ASN-string matching, "
             "TLS summary, Shodan/Censys) — no port scanning, no traceroute, no "
             "firewall/OS probing.",
    )
    parser.add_argument(
        "--concurrency", type=int, default=None,
        help=f"Max concurrent techniques per layer (default: RECON_CONCURRENCY env, currently {_config.RECON_CONCURRENCY}).",
    )
    parser.add_argument(
        "--top-ports", type=int, default=None,
        help=f"How many of the bundled top-TCP-ports list to scan (default: RECON_PORT_TOP_N env, currently {_config.RECON_PORT_TOP_N}).",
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

    if args.top_ports is not None:
        _config.RECON_PORT_TOP_N = args.top_ports

    results = run_network_recon(
        targets=targets,
        techniques=techniques,
        only_passive=args.only_passive,
        concurrency=args.concurrency,
    )

    for result in results:
        print(f"[+] {result.target}: {len(result.techniques_run)} techniques run, "
              f"{len(result.techniques_failed)} failed, "
              f"{len(result.open_ports)} open ports found, "
              f"{result.probe_count} probes sent")
        if result.techniques_failed:
            for name, err in result.techniques_failed.items():
                print(f"    ✗ {name}: {err}")
        if args.print_json:
            print(json.dumps(result.to_dict(), indent=2, default=str))

    return 0


if __name__ == "__main__":
    sys.exit(main())
