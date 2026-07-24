## __init__.py
#
# Each sibling module implements one recon technique (#1-9 in
# reconnaissance/domain_dns/README.md) behind a uniform contract:
#
#   NAME: str                    # matches the filename (without .py)
#   PASSIVE: bool                # True if it sends zero queries to the target's own infra
#   DEPENDS_ON: list[str]        # other technique NAMEs that must run first
#   TOOLS: list[str]             # reconnaissance.tools.catalog keys this technique may use
#   def run(ctx: DnsReconContext) -> dict: ...
#
# orchestrator.py topologically sorts on DEPENDS_ON and calls run(ctx) for each.
