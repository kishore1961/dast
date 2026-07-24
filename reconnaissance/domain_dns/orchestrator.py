## orchestrator.py
#
# run_domain_recon(): the entry point that runs some/all of the 9 domain_dns
# techniques against one or more target domains. Same shape as
# web_application/orchestrator.py (dependency-ordered via the shared
# _orchestrator_base, concurrent per layer, one technique's failure never aborts the
# run, --only-passive gating) — see that module's docstring for the full rationale;
# this one just adapts it to DnsReconContext/DomainProfile instead of
# WebReconContext/HostProfile.

from __future__ import annotations

import concurrent.futures
from types import ModuleType
from typing import Dict, List, Optional, Sequence

from scan.layout import build_run_id, utc_now_iso

from .. import _config
from .._orchestrator_base import load_techniques, topological_layers
from .._storage import save_consolidated, save_technique_result
from .context import DnsReconContext
from .models import DnsReconResult

# Registration order only matters for readability — actual execution order comes from
# the topological sort below, driven by each module's DEPENDS_ON.
_TECHNIQUE_MODULE_NAMES = [
    "subdomain_enum_passive",
    "dns_records",
    "whois_lookup",
    "wildcard_detect",
    "subdomain_enum_active",
    "permutation",
    "zone_transfer",
    "reverse_dns",
    "takeover",
]


def _load_techniques(names: Optional[Sequence[str]] = None) -> Dict[str, ModuleType]:
    return load_techniques(__package__, _TECHNIQUE_MODULE_NAMES, names)


def run_domain_recon(
    targets: Sequence[str],
    techniques: Optional[Sequence[str]] = None,
    only_passive: bool = False,
    concurrency: Optional[int] = None,
    resolvers: Optional[List[str]] = None,
) -> List[DnsReconResult]:
    """Run domain/DNS recon against one or more root domains. Returns one
    DnsReconResult per target, and writes Output/<hostname>/recon/domain_dns/
    <technique>.json + the consolidated Output/<hostname>/recon/domain_dns.json."""
    modules = _load_techniques(techniques)
    layers = topological_layers(modules)
    max_workers = concurrency or _config.RECON_CONCURRENCY
    resolvers = resolvers or (_config.RECON_DNS_RESOLVERS or None)

    results: List[DnsReconResult] = []
    for target in targets:
        ctx = DnsReconContext(target, only_passive=only_passive, resolvers=resolvers)
        run_id = build_run_id("recon-dns")
        techniques_run: List[str] = []
        techniques_failed: Dict[str, str] = {}
        errors: List[str] = []

        _config.log.info(f"=== domain_dns recon: {target} (run {run_id}) ===")
        for layer in layers:
            with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
                future_to_name = {}
                for name in layer:
                    module = modules[name]
                    is_passive = bool(getattr(module, "PASSIVE", False))
                    if only_passive and not is_passive:
                        _config.log.info(f"  ⏭ skipping active technique '{name}' (--only-passive)")
                        continue
                    future_to_name[pool.submit(_run_one, module, name, ctx)] = name

                for future in concurrent.futures.as_completed(future_to_name):
                    name = future_to_name[future]
                    try:
                        data = future.result()
                        ctx.set_result(name, data)
                        save_technique_result(target, "domain_dns", name, data)
                        techniques_run.append(name)
                    except Exception as e:
                        _config.log.warning(f"  ⚠ Technique '{name}' failed: {e}")
                        techniques_failed[name] = str(e)

        result = DnsReconResult(
            target=target,
            domain="domain_dns",
            run_id=run_id,
            generated_at=utc_now_iso(),
            profile=ctx.profile,
            techniques_run=techniques_run,
            techniques_failed=techniques_failed,
            errors=errors,
            query_count=ctx.query_count,
        )
        result_dict = result.to_dict()
        result_dict["raw_results"] = ctx.results
        save_consolidated(target, "domain_dns", result_dict)
        results.append(result)

    return results


def _run_one(module: ModuleType, name: str, ctx: DnsReconContext) -> Dict:
    return module.run(ctx)
