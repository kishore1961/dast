# llm/

A provider-agnostic LLM client abstraction, intended as the single way this codebase
talks to an LLM.

## Files

- **`interface.py`** — `LLMClient` (ABC), plus normalized `ToolCall`/`LLMResponse`
  dataclasses. All concrete clients speak the same "Anthropic-style" message/tool
  vocabulary so callers (`agent/loop.py`) don't depend on a specific provider.
- **`anthropic.py`, `openai_client.py`, `bedrock.py`** — concrete `LLMClient`
  implementations for Anthropic, OpenAI, and AWS Bedrock respectively.
- **`factory.py`** — `create_llm_client()` reads `llm/config.yaml` and lazily imports
  only the matching provider client, so unused provider SDKs don't need to be installed.
- **`config.yaml`** — currently configured with `provider: bedrock`,
  `model: us.meta.llama3-3-70b-instruct-v1:0`, `region: us-east-1`.
- **`observability.py`** — `wrap_with_observability(client)`: wraps any `LLMClient` so
  every `chat()` call is traced to Langfuse (prompt, response, model, token usage,
  latency) if `LANGFUSE_PUBLIC_KEY`/`LANGFUSE_SECRET_KEY` are set in the environment;
  otherwise returns the client unmodified. `create_llm_client()` calls this
  automatically (`observe=True` by default) — no other code needs to change to get
  tracing. Any Langfuse-side failure (network, bad key, SDK error) is caught and logged,
  never raised — confirmed by testing with intentionally-invalid credentials: the
  Langfuse export failed with a logged 401 while the actual LLM call still succeeded.

## Update: consolidated (Phase 2, done)

This package is now the **single LLM client used across the whole codebase**.
`zap/analyzer.py` was migrated from `agent_config/src/llms/simple_claude.py` onto a
thin `llm/simple.py::ask(prompt) -> str` helper built on `llm.factory.create_llm_client()`
— same behavior (same Bedrock Llama model + bearer-token auth as before, since
`llm/config.yaml` is still `provider: bedrock`), same call sites, verified equivalent by
inspection: `llm/bedrock.py` implements the identical `_ensure_bearer_token()` ABSK
promotion logic and Converse-API call that `agent_config/src/llms/simple_claude.py` did.
`agent/loop.py` (the agentic pipeline) already used `llm/` directly.

Note for anyone re-reading old analysis: despite the name "Claude" throughout
`agent_config/src/llms/simple_claude.py`/`claude.py` and `main.py`'s log lines
("Analyzing Surfaces with Claude"), the model actually called was **Llama 3.3 70B via
AWS Bedrock**, not Anthropic Claude — `ANTHROPIC_API_KEY`/`CLAUDE_API_KEY_1/2` in `.env`
were unused by that code path. This is unchanged by the migration (same model); it's
purely a historical naming artifact worth knowing about if you see "Claude" mentioned
in logs or comments elsewhere in the repo.

The following are now **confirmed fully unused** by any live code path (verified via
`grep` for imports across the repo) and are safe to remove in a future cleanup pass —
left in place here rather than deleted since that's a destructive action out of scope
without explicit user sign-off:
- `llms/` (the 7-line shim) — nothing imported it even before this migration.
- `agent_config/` in its entirety (`src/llms/*`, `src/agents/*`, `src/core/*`,
  `src/utils/*`) — its only non-package caller was `agent_main.py`, which is itself
  dead code (see root `README.md`).
- `bedrock/` — exploratory scripts, never imported by any pipeline; fully superseded by
  `llm/bedrock.py`.
