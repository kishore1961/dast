## _orchestrator_base.py
#
# Shared, domain-agnostic orchestration primitives used by every recon domain's own
# orchestrator.py (web_application/orchestrator.py, domain_dns/orchestrator.py, and
# future domains). Extracted from web_application/orchestrator.py once a second domain
# needed the exact same dependency-layering logic — both functions were already 100%
# generic (operate on Dict[str, ModuleType] + a .DEPENDS_ON attribute, no web-specific
# assumptions), so this is a pure de-duplication, not a new abstraction.
#
# Each domain's orchestrator.py still owns its own run_<domain>_recon() — the shared
# part is just "how to load technique modules by name" and "how to order them into
# concurrency-safe layers." Context construction, result assembly, and the technique
# execution loop stay domain-specific (see web_application/orchestrator.py and
# domain_dns/orchestrator.py for the concrete shape each one uses).

from __future__ import annotations

import importlib
from types import ModuleType
from typing import Dict, List, Optional, Sequence

from . import _config


def load_techniques(
    package: str,
    all_names: Sequence[str],
    requested: Optional[Sequence[str]] = None,
) -> Dict[str, ModuleType]:
    """Dynamically import technique modules from `<package>.techniques.<name>`.

    `all_names` is the domain's full, known technique list (used both as the default
    when `requested` is None and to validate/reject unknown names). `package` should be
    the caller's own `__package__` (e.g. "reconnaissance.web_application") so the
    relative import resolves against the right domain.
    """
    wanted = list(requested) if requested else list(all_names)
    modules: Dict[str, ModuleType] = {}
    for name in wanted:
        if name not in all_names:
            _config.log.warning(f"  ⚠ Unknown technique '{name}', skipping")
            continue
        modules[name] = importlib.import_module(f".techniques.{name}", package=package)
    return modules


def topological_layers(modules: Dict[str, ModuleType]) -> List[List[str]]:
    """Kahn's algorithm, grouped into layers of mutually-independent techniques so an
    orchestrator can run each layer concurrently. Reads each module's DEPENDS_ON list
    (names of other techniques it must run after); a name outside `modules` is ignored
    (e.g. requesting a subset of techniques where a dependency wasn't requested)."""
    names = set(modules.keys())
    deps = {n: [d for d in getattr(modules[n], "DEPENDS_ON", []) if d in names] for n in names}
    remaining = dict(deps)
    layers: List[List[str]] = []
    while remaining:
        ready = sorted(n for n, d in remaining.items() if not d)
        if not ready:
            # Circular or missing dependency — break the cycle by forcing the rest in
            # one final layer rather than hanging the whole run.
            ready = sorted(remaining.keys())
        layers.append(ready)
        for n in ready:
            remaining.pop(n, None)
        for n in remaining:
            remaining[n] = [d for d in remaining[n] if d not in ready]
    return layers
