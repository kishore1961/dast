## orchestrator.py
#
# run_web_recon(): the single entry point that runs some/all of the 17 web_application
# techniques against one or more targets. Dependency-ordered (topological sort on each
# technique module's DEPENDS_ON), runs independent techniques concurrently, isolates
# failures (mirrors attack_surface/orchestration.py's _run_safe so one broken technique
# can't abort the run), and honors --only-passive / the scope guard.

from __future__ import annotations

import concurrent.futures
from types import ModuleType
from typing import Dict, List, Optional, Sequence

from scan.layout import build_run_id, utc_now_iso

from .. import _config
from .._orchestrator_base import load_techniques, topological_layers
from .._storage import save_consolidated, save_technique_result
from ..models import Endpoint, ReconResult
from .context import WebReconContext

# Registration order only matters for readability here — actual execution order comes
# from the topological sort below, driven by each module's DEPENDS_ON.
_TECHNIQUE_MODULE_NAMES = [
    "http_probe",
    "wellknown",
    "tech_fingerprint",
    "waf_detect",
    "cookies",
    "methods",
    "vhosts",
    "auth_flow",
    "error_fingerprint",
    "screenshot",
    "crawler",
    "content_bruteforce",
    "api_discovery",
    "param_discovery",
    "js_recon",
    "cms_enum",
    "third_party",
]


def _load_techniques(names: Optional[Sequence[str]] = None) -> Dict[str, ModuleType]:
    return load_techniques(__package__, _TECHNIQUE_MODULE_NAMES, names)


def run_web_recon(
    targets: Sequence[str],
    techniques: Optional[Sequence[str]] = None,
    only_passive: bool = False,
    concurrency: Optional[int] = None,
    http_timeout: Optional[float] = None,
) -> List[ReconResult]:
    """Run web-application recon against one or more targets. Returns one ReconResult
    per target, and writes Output/<hostname>/recon/web_application/<technique>.json +
    the consolidated Output/<hostname>/recon/web_application.json for each.

    `http_timeout`, when given, is threaded into each target's WebReconContext
    directly rather than mutating the _config module global — a coherence-pass fix:
    the old approach (cli.py setting _config.RECON_HTTP_TIMEOUT) worked for a single
    CLI invocation but would leak across calls the moment something (recon.py,
    reconnaissance/bench/) calls run_web_recon() more than once in the same process.
    """
    modules = _load_techniques(techniques)
    layers = topological_layers(modules)
    max_workers = concurrency or _config.RECON_CONCURRENCY

    results: List[ReconResult] = []
    for target in targets:
        ctx_kwargs = {"only_passive": only_passive}
        if http_timeout is not None:
            ctx_kwargs["http_timeout"] = http_timeout
        ctx = WebReconContext(target, **ctx_kwargs)
        run_id = build_run_id("recon-web")
        techniques_run: List[str] = []
        techniques_failed: Dict[str, str] = {}
        errors: List[str] = []

        _config.log.info(f"=== web_application recon: {target} (run {run_id}) ===")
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
                        save_technique_result(target, "web_application", name, data)
                        techniques_run.append(name)
                    except Exception as e:
                        _config.log.warning(f"  ⚠ Technique '{name}' failed: {e}")
                        techniques_failed[name] = str(e)

        sync_crawled_urls_to_profile(ctx)

        result = ReconResult(
            target=target,
            domain="web_application",
            run_id=run_id,
            generated_at=utc_now_iso(),
            hosts=[ctx.profile],
            techniques_run=techniques_run,
            techniques_failed=techniques_failed,
            errors=errors,
            request_count=ctx.request_count,
        )
        result_dict = result.to_dict()
        result_dict["raw_results"] = ctx.results
        save_consolidated(target, "web_application", result_dict)
        results.append(result)

    return results


def _run_one(module: ModuleType, name: str, ctx: WebReconContext) -> Dict:
    return module.run(ctx)


def sync_crawled_urls_to_profile(ctx: WebReconContext) -> None:
    """Techniques record discovered URLs into ctx.crawled_urls (via
    ctx.record_urls()) as they run, but that's working state, not the final
    HostProfile — this syncs it into profile.endpoints so it actually reaches the
    consolidated JSON/report. (Found via the bench harness: a real testfire.net run had
    407 crawled URLs but reported 0 endpoints before this fix — see
    tests/test_recon_web.py.)"""
    ctx.profile.endpoints = [Endpoint(url=u, source="crawled") for u in sorted(ctx.crawled_urls)]
