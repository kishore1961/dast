"""Single entry point that runs the entire reconnaissance module — every built recon
domain — against one target.

Chains, in phase-model order (see reconnaissance/README.md's phase model: DNS/certs
are earlier-phase discovery, web app / network infra / cloud are later-phase):
  STEP 1  reconnaissance.domain_dns.run_domain_recon                  (subdomains, DNS records, WHOIS, ...)
  STEP 2  reconnaissance.certificates_identity.run_cert_recon         (CT logs, live cert/chain, weak-TLS, mTLS)
  STEP 3  reconnaissance.web_application.run_web_recon                (the 17-technique web recon suite)
  STEP 4  reconnaissance.network_infrastructure.run_network_recon     (ASN/ports/services/OS/CDN/cloud/firewall — delegates TLS back to step 2's domain)
  STEP 5  reconnaissance.cloud_thirdparty.run_cloud_recon             (buckets, cloud metadata refs, SaaS/dev-stage exposure, leaked cloud keys)
  STEP 6  reconnaissance.content_discovery.run_content_recon          (search/code/paste dorking, Wayback URLs, document metadata, bucket + exposed-.git/.env discovery)

Each domain runs against the *same* single target given (or read from .env's
TARGET_URL, matching main.py's convention) — this does NOT fan web_application/
network_infrastructure/cloud_thirdparty out across every subdomain domain_dns discovers.
That cross-domain target-expansion integration is documented (reconnaissance/README.md
section 5) but deliberately not wired here or anywhere else in this repo yet;
wikipedia.org alone turned up 753 subdomains during domain_dns's own testing, so
blindly fanning out would make runtime unpredictable. This script keeps that status
quo, it doesn't change it.

One domain failing entirely (e.g. no network) does not prevent the others from
running — same "one technique's failure never aborts the run" philosophy every
domain's own orchestrator already uses internally.

Writes Output/<hostname>/recon/summary.json: a lightweight, this-run-only summary
(per-domain technique counts, all findings merged and sorted by severity, discovered
subdomain/hostname lists). This is deliberately NOT the full asset_inventory.json
schema documented in reconnaissance/aggregation_correlation/README.md (scope
validation, assets[].risk_score, leaks, cloud_assets, change detection against prior
runs, ...) — that remains a separate, not-yet-built domain with its own real scope/
scoring logic. Writing a partial imitation of that schema here would be worse than
clearly not claiming to be it.

Usage:
  TARGET_URL=http://testfire.net/  python recon.py
  python recon.py --target testfire.net                # bare domain or full URL, either works
  python recon.py --only-passive
  python recon.py --skip domain_dns,certificates_identity
"""
from __future__ import annotations

import argparse
import os
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from dotenv import load_dotenv

from reconnaissance.certificates_identity import run_cert_recon
from reconnaissance.cloud_thirdparty import run_cloud_recon
from reconnaissance.content_discovery import run_content_recon
from reconnaissance.domain_dns import run_domain_recon
from reconnaissance.network_infrastructure import run_network_recon
from reconnaissance.web_application import run_web_recon
from scan.layout import build_run_id, target_folder_from_url, utc_now_iso, write_json_atomic

ALL_DOMAINS = [
    "domain_dns", "certificates_identity", "web_application",
    "network_infrastructure", "cloud_thirdparty", "content_discovery",
]
SEVERITY_ORDER = ["high", "medium", "low", "info"]


def _derive_targets(raw_target: str) -> tuple[str, str]:
    """Returns (bare_domain, full_url) from either a bare domain or a full URL."""
    if "://" in raw_target:
        url = raw_target
        domain = urlparse(raw_target).netloc.split(":")[0]
    else:
        domain = raw_target.strip().rstrip("/")
        url = f"https://{domain}/"
    return domain, url


def _run_domain_dns(domain: str, only_passive: bool) -> Dict[str, Any]:
    print("\n" + "=" * 60 + f"\nSTEP 1: domain_dns — {domain}\n" + "=" * 60)
    try:
        result = run_domain_recon([domain], only_passive=only_passive)[0]
        print(f"[+] domain_dns: {len(result.techniques_run)} techniques run, "
              f"{len(result.techniques_failed)} failed, "
              f"{len(result.subdomain_names)} subdomains found, "
              f"{result.query_count} queries sent")
        return {
            "status": "ok",
            "techniques_run": result.techniques_run,
            "techniques_failed": result.techniques_failed,
            "query_count": result.query_count,
            "subdomains_found": result.subdomain_names,
            "nameservers": result.profile.nameservers,
            "findings": result.all_findings,
        }
    except Exception as e:
        print(f"[!] domain_dns failed entirely: {e}")
        return {"status": "error", "error": str(e), "findings": []}


def _run_certificates_identity(domain: str, only_passive: bool) -> Dict[str, Any]:
    print("\n" + "=" * 60 + f"\nSTEP 2: certificates_identity — {domain}\n" + "=" * 60)
    try:
        result = run_cert_recon([domain], only_passive=only_passive)[0]
        print(f"[+] certificates_identity: {len(result.techniques_run)} techniques run, "
              f"{len(result.techniques_failed)} failed, "
              f"{len(result.hostnames_found)} hostnames found via certs, "
              f"{result.query_count} queries sent")
        return {
            "status": "ok",
            "techniques_run": result.techniques_run,
            "techniques_failed": result.techniques_failed,
            "query_count": result.query_count,
            "hostnames_found": result.hostnames_found,
            "weak_protocols_confirmed": result.profile.weak_protocols_confirmed,
            "findings": result.all_findings,
        }
    except Exception as e:
        print(f"[!] certificates_identity failed entirely: {e}")
        return {"status": "error", "error": str(e), "findings": []}


def _run_web_application(url: str, only_passive: bool) -> Dict[str, Any]:
    print("\n" + "=" * 60 + f"\nSTEP 3: web_application — {url}\n" + "=" * 60)
    try:
        result = run_web_recon([url], only_passive=only_passive)[0]
        print(f"[+] web_application: {len(result.techniques_run)} techniques run, "
              f"{len(result.techniques_failed)} failed, "
              f"{len(result.all_findings)} findings, "
              f"{result.request_count} requests sent")
        return {
            "status": "ok",
            "techniques_run": result.techniques_run,
            "techniques_failed": result.techniques_failed,
            "request_count": result.request_count,
            "findings": result.all_findings,
        }
    except Exception as e:
        print(f"[!] web_application failed entirely: {e}")
        return {"status": "error", "error": str(e), "findings": []}


def _run_network_infrastructure(domain: str, only_passive: bool) -> Dict[str, Any]:
    print("\n" + "=" * 60 + f"\nSTEP 4: network_infrastructure — {domain}\n" + "=" * 60)
    try:
        result = run_network_recon([domain], only_passive=only_passive)[0]
        print(f"[+] network_infrastructure: {len(result.techniques_run)} techniques run, "
              f"{len(result.techniques_failed)} failed, "
              f"{len(result.open_ports)} open ports found, "
              f"{result.probe_count} probes sent")
        return {
            "status": "ok",
            "techniques_run": result.techniques_run,
            "techniques_failed": result.techniques_failed,
            "probe_count": result.probe_count,
            "open_ports": result.open_ports,
            "asn": result.profile.asn,
            "asn_org": result.profile.asn_org,
            "cdn": result.profile.cdn,
            "cloud_provider": result.profile.cloud_provider,
            "findings": result.all_findings,
        }
    except Exception as e:
        print(f"[!] network_infrastructure failed entirely: {e}")
        return {"status": "error", "error": str(e), "findings": []}


def _run_cloud_thirdparty(domain: str, only_passive: bool) -> Dict[str, Any]:
    print("\n" + "=" * 60 + f"\nSTEP 5: cloud_thirdparty — {domain}\n" + "=" * 60)
    try:
        result = run_cloud_recon([domain], only_passive=only_passive)[0]
        print(f"[+] cloud_thirdparty: {len(result.techniques_run)} techniques run, "
              f"{len(result.techniques_failed)} failed, "
              f"{len(result.profile.buckets)} bucket candidates, "
              f"{len(result.exposed_buckets)} exposed, "
              f"{result.request_count} requests sent")
        return {
            "status": "ok",
            "techniques_run": result.techniques_run,
            "techniques_failed": result.techniques_failed,
            "request_count": result.request_count,
            "bucket_candidates": len(result.profile.buckets),
            "exposed_buckets": result.exposed_buckets,
            "saas_instances": [s.subdomain for s in result.profile.saas_instances if s.confirmed],
            "devstage_hosts": [h.subdomain for h in result.profile.devstage_hosts if h.confirmed],
            "findings": result.all_findings,
        }
    except Exception as e:
        print(f"[!] cloud_thirdparty failed entirely: {e}")
        return {"status": "error", "error": str(e), "findings": []}


def _run_content_discovery(domain: str, only_passive: bool) -> Dict[str, Any]:
    print("\n" + "=" * 60 + f"\nSTEP 6: content_discovery — {domain}\n" + "=" * 60)
    try:
        result = run_content_recon([domain], only_passive=only_passive)[0]
        print(f"[+] content_discovery: {len(result.techniques_run)} techniques run, "
              f"{len(result.techniques_failed)} failed, "
              f"{len(result.all_urls)} URLs, {len(result.all_leaks)} leaks, "
              f"{len(result.profile.vcs_exposures)} VCS exposures, "
              f"{result.request_count} requests sent")
        return {
            "status": "ok",
            "techniques_run": result.techniques_run,
            "techniques_failed": result.techniques_failed,
            "request_count": result.request_count,
            "urls_found": len(result.all_urls),
            "leaks": result.all_leaks,
            "vcs_exposures": [v.to_dict() for v in result.profile.vcs_exposures],
            "bucket_candidates": len(result.profile.buckets),
            "findings": result.all_findings,
        }
    except Exception as e:
        print(f"[!] content_discovery failed entirely: {e}")
        return {"status": "error", "error": str(e), "findings": []}


def _merge_findings(*domain_results: Dict[str, Any]) -> List[Dict[str, Any]]:
    all_findings = [f for r in domain_results for f in r.get("findings", [])]
    return sorted(
        all_findings,
        key=lambda f: SEVERITY_ORDER.index(f.get("severity", "info"))
        if f.get("severity") in SEVERITY_ORDER else len(SEVERITY_ORDER),
    )


def run_recon(raw_target: str, only_passive: bool = False, skip: Optional[List[str]] = None) -> Dict[str, Any]:
    """Runs every non-skipped recon domain against one target. Returns the
    consolidated summary dict (same shape written to Output/<hostname>/recon/summary.json)."""
    domain, url = _derive_targets(raw_target)
    skip = set(skip or [])
    run_id = build_run_id("recon-all")

    print("=" * 60 + f"\nreconnaissance: full run\n  Target: {raw_target}"
          f"\n  Domain: {domain}  URL: {url}\n  Only-passive: {only_passive}\n" + "=" * 60)

    domain_dns_result = (
        _run_domain_dns(domain, only_passive) if "domain_dns" not in skip
        else {"status": "skipped", "findings": []}
    )
    certs_result = (
        _run_certificates_identity(domain, only_passive) if "certificates_identity" not in skip
        else {"status": "skipped", "findings": []}
    )
    web_result = (
        _run_web_application(url, only_passive) if "web_application" not in skip
        else {"status": "skipped", "findings": []}
    )
    network_result = (
        _run_network_infrastructure(domain, only_passive) if "network_infrastructure" not in skip
        else {"status": "skipped", "findings": []}
    )
    cloud_result = (
        _run_cloud_thirdparty(domain, only_passive) if "cloud_thirdparty" not in skip
        else {"status": "skipped", "findings": []}
    )
    content_result = (
        _run_content_discovery(domain, only_passive) if "content_discovery" not in skip
        else {"status": "skipped", "findings": []}
    )

    all_findings = _merge_findings(
        domain_dns_result, certs_result, web_result, network_result, cloud_result, content_result
    )
    findings_by_severity = {sev: 0 for sev in SEVERITY_ORDER}
    for f in all_findings:
        sev = f.get("severity", "info")
        if sev in findings_by_severity:
            findings_by_severity[sev] += 1

    summary = {
        "target": raw_target,
        "domain": domain,
        "url": url,
        "run_id": run_id,
        "generated_at": utc_now_iso(),
        "domain_dns": domain_dns_result,
        "certificates_identity": certs_result,
        "web_application": web_result,
        "network_infrastructure": network_result,
        "cloud_thirdparty": cloud_result,
        "content_discovery": content_result,
        "findings_by_severity": findings_by_severity,
        "all_findings": all_findings,
    }

    output_dir = Path(__file__).parent / "Output" / target_folder_from_url(url) / "recon"
    output_dir.mkdir(parents=True, exist_ok=True)
    summary_path = output_dir / "summary.json"
    write_json_atomic(summary_path, summary)

    print("\n" + "=" * 60 + "\nreconnaissance: complete\n" + "=" * 60)
    print(f"  Findings: {sum(findings_by_severity.values())} "
          f"({', '.join(f'{v} {k}' for k, v in findings_by_severity.items() if v)})")
    print(f"  Summary written: {summary_path}")

    return summary


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Run the entire reconnaissance module (domain_dns + "
                    "certificates_identity + web_application + network_infrastructure + "
                    "cloud_thirdparty + content_discovery) against one target.")
    parser.add_argument("--target", type=str, default=None,
                        help="Bare domain or full URL. Defaults to .env's TARGET_URL.")
    parser.add_argument("--only-passive", action="store_true",
                        help="Pass --only-passive through to every domain.")
    parser.add_argument("--skip", type=str, default=None,
                        help=f"Comma-separated domains to skip. Choices: {', '.join(ALL_DOMAINS)}")
    args = parser.parse_args()

    load_dotenv(override=True)
    raw_target = args.target or os.environ.get("TARGET_URL", "")
    if not raw_target:
        raise ValueError("[!] --target not given and TARGET_URL is not set (env or .env).")

    skip = [s.strip() for s in args.skip.split(",") if s.strip()] if args.skip else []
    unknown = set(skip) - set(ALL_DOMAINS)
    if unknown:
        raise ValueError(f"[!] --skip has unknown domain(s): {sorted(unknown)}. Choices: {ALL_DOMAINS}")

    run_recon(raw_target, only_passive=args.only_passive, skip=skip)


if __name__ == "__main__":
    main()
