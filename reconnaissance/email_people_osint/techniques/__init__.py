## __init__.py
#
# Each sibling module implements one recon technique (the 8 in
# reconnaissance/email_people_osint/README.md) behind a uniform contract:
#
#   NAME: str                    # matches the filename (without .py)
#   PASSIVE: bool                # True if it queries only third parties / scrapes the
#                                 # target's already-published pages and sends zero
#                                 # *additional* probes; False for smtp_verify only
#   DEPENDS_ON: list[str]        # other technique NAMEs that must run first
#   TOOLS: list[str]             # reconnaissance.tools.catalog keys this technique may use
#   def run(ctx: PeopleReconContext) -> dict: ...
#
# orchestrator.py topologically sorts on DEPENDS_ON and calls run(ctx) for each.
