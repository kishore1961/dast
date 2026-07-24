## __init__.py
#
# Each sibling module implements one recon technique (#1-11 in
# reconnaissance/network_infrastructure/README.md) behind a uniform contract:
#
#   NAME: str                    # matches the filename (without .py)
#   PASSIVE: bool                # True if it sends zero *additional* requests beyond
#                                 # the domain's baseline probes
#   DEPENDS_ON: list[str]        # other technique NAMEs that must run first
#   TOOLS: list[str]             # reconnaissance.tools.catalog keys this technique may use
#   def run(ctx: NetworkReconContext) -> dict: ...
#
# orchestrator.py topologically sorts on DEPENDS_ON and calls run(ctx) for each.
