## __init__.py
#
# Each sibling module implements one recon technique (#1-6 in
# reconnaissance/cloud_thirdparty/README.md) behind a uniform contract:
#
#   NAME: str                    # matches the filename (without .py)
#   PASSIVE: bool                # True if it queries only DNS / already-collected data,
#                                 # with any genuinely additional HTTP touch internally
#                                 # gated on ctx.only_passive
#   DEPENDS_ON: list[str]        # other technique NAMEs that must run first
#   TOOLS: list[str]             # reconnaissance.tools.catalog keys this technique may use
#   def run(ctx: CloudReconContext) -> dict: ...
#
# orchestrator.py topologically sorts on DEPENDS_ON and calls run(ctx) for each.
