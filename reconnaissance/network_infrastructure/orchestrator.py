## orchestrator.py
#
# run_network_recon(): the entry point that runs some/all of the 11
# network_infrastructure techniques against one or more target hosts. Same shape as
# certificates_identity/orchestrator.py (dependency-ordered via the shared
# _orchestrator_base, concurrent per layer, one technique's failure never aborts the
# run, --only-passive gating) — adapted to NetworkReconContext/HostNetworkProfile.

from __future__ import annotations

import concurrent.futures
from types import ModuleType
from typing import Dict, List, Optional, Sequence

from scan.layout import build_run_id, utc_now_iso

from .. import _config
from .._orchestrator_base import load_techniques, topological_layers
from .._storage import save_consolidated, save_technique_result
from .context import NetworkReconContext
from .models import NetworkReconResult

_TECHNIQUE_MODULE_NAMES = [
    "asn_lookup",
    "port_scan_tcp",
    "port_scan_udp",
    "service_fingerprint",
    "os_fingerprint",
    "traceroute",
    "cdn_waf_detect",
    "cloud_fingerprint",
    "firewall_detect",
    "tls_inspect",
    "exposure_search",
]


def _load_techniques(names: Optional[Sequence[str]] = None) -> Dict[str, ModuleType]:
    return load_techniques(__package__, _TECHNIQUE_MODULE_NAMES, names)


def run_network_recon(
    targets: Sequence[str],
    techniques: Optional[Sequence[str]] = None,
    only_passive: bool = False,
    concurrency: Optional[int] = None,
) -> List[NetworkReconResult]:
    """Run network/infrastructure recon against one or more target hosts. Returns one
    NetworkReconResult per target, and writes
    Output/<hostname>/recon/network_infrastructure/<technique>.json + the consolidated
    Output/<hostname>/recon/network_infrastructure.json."""
    modules = _load_techniques(techniques)
    layers = topological_layers(modules)
    max_workers = concurrency or _config.RECON_CONCURRENCY

    results: List[NetworkReconResult] = []
    for target in targets:
        ctx = NetworkReconContext(target, only_passive=only_passive)
        run_id = build_run_id("recon-net")
        techniques_run: List[str] = []
        techniques_failed: Dict[str, str] = {}
        errors: List[str] = []

        _config.log.info(f"=== network_infrastructure recon: {target} (run {run_id}) ===")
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
                        save_technique_result(target, "network_infrastructure", name, data)
                        techniques_run.append(name)
                    except Exception as e:
                        _config.log.warning(f"  ⚠ Technique '{name}' failed: {e}")
                        techniques_failed[name] = str(e)

        result = NetworkReconResult(
            target=target,
            domain="network_infrastructure",
            run_id=run_id,
            generated_at=utc_now_iso(),
            profile=ctx.profile,
            techniques_run=techniques_run,
            techniques_failed=techniques_failed,
            errors=errors,
            probe_count=ctx.probe_count,
        )
        result_dict = result.to_dict()
        result_dict["raw_results"] = ctx.results
        save_consolidated(target, "network_infrastructure", result_dict)
        results.append(result)

    return results


def _run_one(module: ModuleType, name: str, ctx: NetworkReconContext) -> Dict:
    return module.run(ctx)
