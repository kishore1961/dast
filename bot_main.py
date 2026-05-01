## bot_main.py

#!/usr/bin/env python3
"""
botmgmt-detect: Bot Management Detection Tool
Detects bot management presence through behavioral analysis
"""

import argparse
import sys
import json
import asyncio
import os
from dotenv import load_dotenv

# === FIX: Add bot_management to Python path ===
BOT_MGMT_PATH = os.path.join(os.path.dirname(__file__), 'bot_management')
if BOT_MGMT_PATH not in sys.path:
    sys.path.insert(0, BOT_MGMT_PATH)

# Now import directly (not from bot_management)
from orchestrator import Orchestrator


def load_target_url():
    """Load target URL from .env file"""
    load_dotenv()
    return os.getenv("TARGET_URL")


def parse_args():
    parser = argparse.ArgumentParser(
        prog="botmgmt-detect",
        description="Detect bot management systems through behavioral analysis",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  botmgmt-detect                              # Uses TARGET_URL from .env
  botmgmt-detect https://example.com          # Override with CLI argument
  botmgmt-detect --verbose
  botmgmt-detect --output json --outfile report.json
  botmgmt-detect --modules fingerprint,events,cookies
  botmgmt-detect --timeout 60 --headed
        """
    )

    parser.add_argument(
        "url",
        nargs="?",
        default=None,
        help="Target URL to analyze (optional, defaults to TARGET_URL in .env)"
    )

    parser.add_argument(
        "--verbose", "-v",
        action="store_true",
        default=False,
        help="Enable verbose output"
    )

    parser.add_argument(
        "--output", "-o",
        choices=["console", "json"],
        default="console",
        help="Output format (default: console)"
    )

    parser.add_argument(
        "--outfile", "-f",
        default=None,
        help="Write report to file"
    )

    parser.add_argument(
        "--timeout", "-t",
        type=int,
        default=45,
        help="Overall timeout in seconds (default: 45)"
    )

    parser.add_argument(
        "--headed",
        action="store_true",
        default=False,
        help="Run browser in headed mode (visible)"
    )

    parser.add_argument(
        "--modules", "-m",
        default=None,
        help="Comma-separated list of modules to run (default: all). "
             "Options: response_diff,js_behavior,cookies,fingerprint,"
             "events,network,challenge,tls"
    )

    parser.add_argument(
        "--mode",
        choices=["passive", "active"],
        default="passive",
        help="Detection mode. passive=detect+assess, active=detect+assess+bypass testing (default: passive)"
    )

    parser.add_argument(
        "--skip-browser",
        action="store_true",
        default=False,
        help="Skip browser-based modules (only run HTTP-level tests)"
    )

    return parser.parse_args()


def resolve_target_url(args):
    """Resolve target URL from args or .env file"""
    if args.url:
        return args.url
    
    env_url = load_target_url()
    if env_url:
        return env_url
    
    return None


def main():
    args = parse_args()

    target_url = resolve_target_url(args)
    
    if not target_url:
        print("[!] Error: No target URL provided")
        print("    Provide URL as argument: python bot_main.py https://example.com")
        print("    Or set TARGET_URL in .env file")
        sys.exit(1)
    
    print(f"[*] Target: {target_url}")

    selected_modules = None
    if args.modules:
        selected_modules = [m.strip() for m in args.modules.split(",")]

    orchestrator = Orchestrator(
        url=target_url,
        verbose=args.verbose,
        timeout=args.timeout,
        headed=args.headed,
        selected_modules=selected_modules,
        skip_browser=args.skip_browser,
        output_format=args.output
    )

    try:
        results = asyncio.run(orchestrator.run())
    except KeyboardInterrupt:
        print("\n[!] Interrupted by user")
        sys.exit(1)
    except Exception as e:
        print(f"\n[!] Fatal error: {e}")
        if args.verbose:
            import traceback
            traceback.print_exc()
        sys.exit(1)

    if args.output == "json":
        report = json.dumps(results, indent=2, default=str)
        if args.outfile:
            with open(args.outfile, "w") as f:
                f.write(report)
            print(f"[+] Report written to {args.outfile}")
        else:
            print(report)
    else:
        if args.outfile:
            with open(args.outfile, "w") as f:
                f.write(json.dumps(results, indent=2, default=str))
            print(f"\n[+] JSON data also written to {args.outfile}")


if __name__ == "__main__":
    main()

