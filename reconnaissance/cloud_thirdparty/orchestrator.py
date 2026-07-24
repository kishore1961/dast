## orchestrator.py
#
# run_cloud_recon(): the entry point that runs some/all of the 6 cloud_thirdparty
# techniques against one or more target domains. Same shape as the other built domains'
# orchestrators (dependency-ordered via the shared _orchestrator_base, concurrent per
# layer, one technique's failure never aborts the run, --only-passive gating) — adapted
# to CloudReconContext/CloudThirdPartyProfile.

from __future__ import annotations

import concurrent.futures
from types import ModuleType
from typing import Dict, List, Optional, Sequence

from scan.layout import build_run_id, utc_now_iso

from .. import _config
from .._orchestrator_base import load_techniques, topological_layers
from .._storage import save_consolidated, save_technique_result
from .context import CloudReconContext
from .models import CloudReconResult

_TECHNIQUE_MODULE_NAMES = [
    "bucket_enum",
    "bucket_perms",
    "metadata_map",
    "saas_exposure",
    "cicd_devstage",
    "key_leaks",
]


def _load_techniques(names: Optional[Sequence[str]] = None) -> Dict[str, ModuleType]:
    return load_techniques(__package__, _TECHNIQUE_MODULE_NAMES, names)


def run_cloud_recon(
    targets: Sequence[str],
    techniques: Optional[Sequence[str]] = None,
    only_passive: bool = False,
    concurrency: Optional[int] = None,
) -> List[CloudReconResult]:
    """Run cloud & third-party recon against one or more target domains. Returns one
    CloudReconResult per target, and writes
    Output/<hostname>/recon/cloud_thirdparty/<technique>.json + the consolidated
    Output/<hostname>/recon/cloud_thirdparty.json."""
    modules = _load_techniques(techniques)
    layers = topological_layers(modules)
    max_workers = concurrency or _config.RECON_CONCURRENCY

    results: List[CloudReconResult] = []
    for target in targets:
        ctx = CloudReconContext(target, only_passive=only_passive)
        run_id = build_run_id("recon-cloud")
        techniques_run: List[str] = []
        techniques_failed: Dict[str, str] = {}
        errors: List[str] = []

        _config.log.info(f"=== cloud_thirdparty recon: {target} (run {run_id}) ===")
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
                        save_technique_result(target, "cloud_thirdparty", name, data)
                        techniques_run.append(name)
                    except Exception as e:
                        _config.log.warning(f"  ⚠ Technique '{name}' failed: {e}")
                        techniques_failed[name] = str(e)

        result = CloudReconResult(
            target=target,
            domain="cloud_thirdparty",
            run_id=run_id,
            generated_at=utc_now_iso(),
            profile=ctx.profile,
            techniques_run=techniques_run,
            techniques_failed=techniques_failed,
            errors=errors,
            request_count=ctx.request_count,
        )
        result_dict = result.to_dict()
        result_dict["raw_results"] = ctx.results
        save_consolidated(target, "cloud_thirdparty", result_dict)
        results.append(result)

    return results


def _run_one(module: ModuleType, name: str, ctx: CloudReconContext) -> Dict:
    return module.run(ctx)
