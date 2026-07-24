## __init__.py
#
# Each sibling module implements one recon technique (#1-7 in
# reconnaissance/content_discovery/README.md) behind a uniform contract:
#
#   NAME: str                    # matches the filename (without .py)
#   PASSIVE: bool                # True if it queries only third parties / sends zero
#                                 # *additional* requests to the target itself
#   DEPENDS_ON: list[str]        # other technique NAMEs that must run first
#   TOOLS: list[str]             # reconnaissance.tools.catalog keys this technique may use
#   def run(ctx: ContentReconContext) -> dict: ...
#
# orchestrator.py topologically sorts on DEPENDS_ON and calls run(ctx) for each.
