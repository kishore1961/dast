## cli.py
#
# `python -m reconnaissance.domain_dns ...` — see
# reconnaissance/domain_dns/README.md's "Architecture & how to run" section.

from __future__ import annotations

import argparse
import json
import sys
from typing import List, Optional

from .. import _config
from .orchestrator import _TECHNIQUE_MODULE_NAMES, run_domain_recon


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m reconnaissance.domain_dns",
        description="Domain & DNS reconnaissance: subdomain enumeration, DNS records, "
                    "WHOIS, zone transfer, subdomain takeover detection, and more. See "
                    "reconnaissance/domain_dns/README.md.",
    )
    parser.add_argument(
        "--target", action="append", dest="targets", default=[],
        help="Target root domain (repeatable), e.g. testfire.net. At least one --target "
             "or --domains is required.",
    )
    parser.add_argument(
        "--domains", type=str, default=None,
        help="Comma-separated list of target root domains (alternative to repeating --target).",
    )
    parser.add_argument(
        "--techniques", type=str, default=None,
        help=f"Comma-separated technique names to run (default: all). Choices: {', '.join(_TECHNIQUE_MODULE_NAMES)}",
    )
    parser.add_argument(
        "--only-passive", action="store_true",
        help="Run only passive techniques (CT logs, DNS record lookups, WHOIS/RDAP) — "
             "no brute-force, permutation, zone-transfer attempts, or takeover probing.",
    )
    parser.add_argument(
        "--concurrency", type=int, default=None,
        help=f"Max concurrent techniques per layer (default: RECON_CONCURRENCY env, currently {_config.RECON_CONCURRENCY}).",
    )
    parser.add_argument(
        "--resolvers", type=str, default=None,
        help="Comma-separated DNS resolver IPs (default: RECON_DNS_RESOLVERS env, or system resolver).",
    )
    parser.add_argument(
        "--print-json", action="store_true",
        help="Print the consolidated result JSON to stdout in addition to writing it to Output/.",
    )
    return parser


def _collect_targets(args: argparse.Namespace) -> List[str]:
    targets = list(args.targets)
    if args.domains:
        targets.extend(d.strip() for d in args.domains.split(",") if d.strip())
    return targets


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    targets = _collect_targets(args)
    if not targets:
        parser.error("at least one --target or --domains is required")

    techniques = [t.strip() for t in args.techniques.split(",") if t.strip()] if args.techniques else None
    resolvers = [r.strip() for r in args.resolvers.split(",") if r.strip()] if args.resolvers else None

    results = run_domain_recon(
        targets=targets,
        techniques=techniques,
        only_passive=args.only_passive,
        concurrency=args.concurrency,
        resolvers=resolvers,
    )

    for result in results:
        print(f"[+] {result.target}: {len(result.techniques_run)} techniques run, "
              f"{len(result.techniques_failed)} failed, "
              f"{len(result.subdomain_names)} subdomains found, "
              f"{result.query_count} DNS/HTTP queries sent")
        if result.techniques_failed:
            for name, err in result.techniques_failed.items():
                print(f"    ✗ {name}: {err}")
        if args.print_json:
            print(json.dumps(result.to_dict(), indent=2, default=str))

    return 0


if __name__ == "__main__":
    sys.exit(main())
