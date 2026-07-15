# llms/

**Confirmed dead code — recommended for removal.** Nothing in the repo imports this
package (`grep` for `from llms` / `import llms` across all `.py` files returns zero
hits outside this directory itself).

`claude.py` (781 lines) is a **literal, verbatim concatenation of 4 files** from
`agent_config/src/llms/*` — `__init__.py`, `claude.py`, `simple_claude.py`, and
`simplest_claude.py`, back to back in that order (confirmed via `diff`). As a direct
consequence:
- `ask()` and `ask_detailed()` are defined **twice** in the same file — the second
  pair silently shadows the first, meaning roughly half the file is unreachable dead
  code even if something did import it.
- Module-level side effects run twice too: a `boto3.client(...)` gets constructed at
  import time, and there are two different, conflicting `REGION`/`MODELS`/
  `DEFAULT_MODEL` blocks where the second overwrites the first.
- 36 `print()` calls throughout instead of logging.

This is superseded by `llm/` — see `llm/README.md` for the actual, consolidated LLM
client used by both `main.py` (via `llm/simple.py`) and `main_attack.py`/`agent/loop.py`
(via `llm/factory.py`). No functionality here is missing from `llm/`.

**Not deleted per explicit instruction to leave files in place this pass** — but there
is no reason to keep this directory; deleting it is a pure win whenever that's approved.
