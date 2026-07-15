# qdrant/

Qdrant vector-DB integration used for RAG enrichment. **Unlike `llms/`, `scanner/`,
`agent_config/`, and `bedrock/`, this package is actually live** — `zap/searcher.py`
(part of the working `main.py` pipeline) imports `qdrant.config`.

## Files

- `config.py` — env-driven Qdrant connection settings + `tools_data()` fixture loader.
- `qdrant_service.py` — `create_collection_if_not_exists`, `insert_records`,
  `list_collections`, `delete_collection`; the module `zap/searcher.py` actually relies
  on transitively.
- `qdrant_main.py` — a standalone seed-data script (not imported by the working
  pipeline).
- `recon_tool.py` — another Qdrant-backed lookup helper, not imported by the working
  pipeline.
- `test_main.py`, `qdrant_test.py` — print-based manual smoke scripts, not real pytest
  tests (zero `assert` statements). Neither is collected by `tests/`'s `pytest.ini`
  (`testpaths = tests`), so they're effectively dead weight from the test runner's
  perspective even though they still work as manually-run scripts.

## Issues found (not fixed — documenting for a future pass)

- **`qdrant_service.py`, `qdrant_test.py`, and `recon_tool.py` each independently
  construct their own `QdrantClient` at import time** — no shared singleton, and no
  `try/except` around the constructor, so a bad `QDRANT_URL`/network failure crashes on
  `import`, not on first use.
- **`qdrant_service.py` also loads a `SentenceTransformer` model at import time**,
  which triggers live HuggingFace network calls as a side effect of merely importing
  the module — verified during this session's testing. No caching guard, no offline
  fallback.
- **`qdrant_main.py`'s `__main__` block deletes every existing Qdrant collection by
  default** before reseeding (`if __name__ == "__main__": ... delete_collection(...)`)
  — a destructive default action with no confirmation prompt or flag to opt out. Fixed
  in this pass: a real import-style bug (it could only run as a script, not as a package
  member — `from qdrant_service import ...` instead of `from qdrant.qdrant_service
  import ...`) and a log-message typo ("fro the collection" → "from the collection").
  The destructive-by-default delete-all behavior itself was **left unchanged** — this is
  existing application behavior in a script not on any live pipeline's critical path,
  and changing runtime semantics beyond fixing the reported bugs was out of scope for
  this pass.
- **Inconsistent import style**: `qdrant_service.py`/`qdrant_test.py`/`recon_tool.py`
  use package-absolute imports (`import qdrant.config as config`), while
  `qdrant_main.py` (before this pass's fix) and `test_main.py` use bare/script-relative
  imports (`from qdrant_service import ...`) — meaning `test_main.py` still only works
  when run as a script from inside `qdrant/`, not as a package member.
