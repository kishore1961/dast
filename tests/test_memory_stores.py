"""Round-trip tests for memory/{episodic,semantic,procedural}.py's persist()/load
paths, plus a write-failure case — write paths previously had no error handling at
all (unlike the read paths, which were already defensive) and would propagate an
uncaught exception on a disk-full/permission error mid-scan."""
import pytest

from memory.episodic import EpisodicMemoryStore
from memory.semantic import SemanticMemoryStore
from memory.procedural import ProceduralMemoryStore
from memory.models import EpisodicEntry, SemanticEntry, ProceduralEntry


@pytest.mark.asyncio
async def test_episodic_round_trip(tmp_path):
    store = EpisodicMemoryStore(tmp_path)
    await store.add(EpisodicEntry(tool_name="sqli_boolean", reason="test"))
    await store.persist()

    reloaded = EpisodicMemoryStore(tmp_path)
    await reloaded.load_from_disk()
    entries = await reloaded.query()
    assert len(entries) == 1
    assert entries[0].tool_name == "sqli_boolean"


@pytest.mark.asyncio
async def test_semantic_round_trip(tmp_path):
    store = SemanticMemoryStore(tmp_path)
    await store.upsert(SemanticEntry(target="http://example.com", key="waf", value="cloudflare"))
    await store.persist()
    assert store.storage_path.exists()
    assert store.storage_path == tmp_path / "semantic.json"


@pytest.mark.asyncio
async def test_procedural_round_trip(tmp_path):
    store = ProceduralMemoryStore(tmp_path)
    await store.add(ProceduralEntry(name="test-skill"))
    await store.persist()
    assert store.storage_path.exists()
    assert store.storage_path == tmp_path / "procedural_learned.yaml"


@pytest.mark.asyncio
async def test_episodic_persist_handles_write_failure_gracefully(tmp_path, monkeypatch):
    """A write failure (e.g. disk full/permission denied) must be logged and
    swallowed, not propagate — previously this had no try/except at all."""
    store = EpisodicMemoryStore(tmp_path)
    await store.add(EpisodicEntry(tool_name="sqli_boolean"))

    def _boom(path, lines):
        raise OSError("simulated disk-full error")

    monkeypatch.setattr(store, "_write_lines_atomic", _boom)
    await store.persist()  # must not raise


@pytest.mark.asyncio
async def test_semantic_persist_handles_write_failure_gracefully(tmp_path, monkeypatch):
    store = SemanticMemoryStore(tmp_path)
    await store.upsert(SemanticEntry(target="http://example.com", key="waf", value="cloudflare"))

    def _boom(path, data):
        raise OSError("simulated disk-full error")

    monkeypatch.setattr(store, "_write_json_atomic", _boom)
    await store.persist()  # must not raise


@pytest.mark.asyncio
async def test_procedural_persist_handles_write_failure_gracefully(tmp_path, monkeypatch):
    store = ProceduralMemoryStore(tmp_path)
    await store.add(ProceduralEntry(name="test-skill"))

    def _boom(path, data):
        raise OSError("simulated disk-full error")

    monkeypatch.setattr(store, "_write_yaml_atomic", _boom)
    await store.persist()  # must not raise
