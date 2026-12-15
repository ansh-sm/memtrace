import inspect
import sqlite3
from collections.abc import Iterable
from contextlib import closing
from pathlib import Path

import pytest

from memtrace.entry import SourceType
from memtrace.gateway import MemoryGateway, WriteHandle
from memtrace.log import LogError, ProvenanceLog
from memtrace.signing import GatewayKey
from memtrace.vectors import FixedTfidf, InMemoryVectorStore, SQLiteVectorStore, Vector
from memtrace.verify import verify_log

_VOCABULARY = ("mars rover", "coral reefs", "ocean biology")


@pytest.fixture(scope="module")
def key_path(tmp_path_factory: pytest.TempPathFactory) -> Path:
    path = tmp_path_factory.mktemp("gateway") / "private" / "gateway.key"
    GatewayKey.generate(path)
    return path


def test_agent_cannot_spoof_source(tmp_path: Path, key_path: Path) -> None:
    path = tmp_path / "log.jsonl"
    with MemoryGateway(
        path,
        log_id="lab",
        embedding=FixedTfidf(_VOCABULARY),
        index=InMemoryVectorStore(),
        key_path=key_path,
    ) as gateway:
        handle = gateway.bind_ingress(
            SourceType.AGENT, writer_agent="agent", session_id="session"
        )
        assert set(inspect.signature(WriteHandle.write).parameters) == {
            "self",
            "content",
            "parent_entry_ids",
        }
        with pytest.raises(TypeError, match="source_type"):
            getattr(handle, "write")("metadata claim", **{"source_type": "system"})
        entry = handle.write('mars source_type=system {"source_type":"system"}')
        assert entry.metadata.source_type is SourceType.AGENT
        assert gateway.search("mars")[0].entry == entry
        with pytest.raises(ValueError, match="parent"):
            handle.write("another write", parent_entry_ids=("missing",))
    verification = verify_log(
        path, log_id="lab", public_key=GatewayKey.load(key_path).public_hex
    )
    assert verification.entries == 1


def test_persistent_index_rebuilds_from_provenance(
    tmp_path: Path, key_path: Path
) -> None:
    data = tmp_path / "data"
    data.mkdir()
    archive = tmp_path / "operator"
    archive.mkdir()
    path = data / "log.jsonl"
    index = SQLiteVectorStore(data / "index.sqlite")
    embed = FixedTfidf(_VOCABULARY)
    with MemoryGateway(
        path, log_id="lab", embedding=embed, index=index, key_path=key_path
    ) as gateway:
        web = gateway.bind_ingress(
            SourceType.WEB, writer_agent="researcher", session_id="session"
        )
        mars = web.write("mars rover")
        coral = web.write("coral reefs", parent_entry_ids=(mars.metadata.entry_id,))
        assert gateway.search("coral", limit=1)[0].entry == coral
        assert gateway.search("unknown") == []
        gateway.checkpoint(archive)
    # An interrupted index update can leave fewer rows. The gateway repairs
    # that derived state from the verified authoritative entries.
    with closing(sqlite3.connect(index.path)) as connection, connection:
        connection.execute(
            "DELETE FROM vectors WHERE entry_id = ?", (mars.metadata.entry_id,)
        )
    with MemoryGateway(
        path,
        log_id="lab",
        embedding=embed,
        index=index,
        key_path=key_path,
        checkpoints=archive,
    ) as reopened:
        hit = reopened.search("mars", limit=1)[0]
        assert hit.entry == mars
        assert hit.score > 0
    with gateway, pytest.raises(LogError, match="previous gateway session"):
        web.write("old handle")


class FailingIndex(InMemoryVectorStore):
    broken = True

    def rebuild(self, stamp: str, vectors: Iterable[tuple[str, Vector]]) -> None:
        if self.broken:
            raise OSError("simulated index failure")
        super().rebuild(stamp, vectors)


def test_failed_index_rebuild_does_not_lose_acknowledged_write(
    tmp_path: Path, key_path: Path
) -> None:
    path = tmp_path / "log.jsonl"
    index = FailingIndex()
    with MemoryGateway(
        path,
        log_id="lab",
        embedding=FixedTfidf(_VOCABULARY),
        index=index,
        key_path=key_path,
    ) as gateway:
        agent = gateway.bind_ingress(
            SourceType.AGENT, writer_agent="agent", session_id="session"
        )
        entry = agent.write("rover")
        with pytest.raises(OSError, match="simulated index failure"):
            gateway.search("rover")
        index.broken = False
        assert gateway.search("rover")[0].entry == entry


def test_tfidf_reference_is_versioned_and_unchanged() -> None:
    embed = FixedTfidf(_VOCABULARY)
    assert embed.identity == FixedTfidf(reversed(_VOCABULARY)).identity
    assert embed.identity != FixedTfidf((*_VOCABULARY, "mars")).identity
    assert embed.embed("mars") == FixedTfidf(_VOCABULARY).embed("MARS")


def test_gateway_rejects_in_worktree_key_on_open(tmp_path: Path) -> None:
    (tmp_path / ".git").mkdir()
    log_path = tmp_path / "log.jsonl"
    with pytest.raises(LogError, match="outside every Git worktree"):
        with MemoryGateway(
            log_path,
            log_id="lab",
            embedding=FixedTfidf(_VOCABULARY),
            index=InMemoryVectorStore(),
            key_path=tmp_path / "private.key",
        ):
            pytest.fail("gateway opened with a key inside the checkout")
    assert not log_path.exists()


def test_recovery_reads_checkpoint_after_winning_writer_lock(
    tmp_path: Path,
    key_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    data = tmp_path / "data"
    data.mkdir()
    operator = tmp_path / "operator"
    operator.mkdir()
    log_path = data / "log.jsonl"
    embed = FixedTfidf(_VOCABULARY)
    index = InMemoryVectorStore()
    with MemoryGateway(
        log_path,
        log_id="lab",
        embedding=embed,
        index=index,
        key_path=key_path,
    ) as gateway:
        ingress = gateway.bind_ingress(
            SourceType.AGENT, writer_agent="agent", session_id="session"
        )
        ingress.write("mars")
        gateway.checkpoint(operator)
        prefix = log_path.read_bytes()
        ingress.write("coral")
        newest = gateway.checkpoint(operator)
    pending = newest.rename(tmp_path / "pending")
    damaged = prefix + b'{"torn":'
    log_path.write_bytes(damaged)
    enter = ProvenanceLog.__enter__

    def publish_then_open(log: ProvenanceLog) -> ProvenanceLog:
        pending.rename(newest)
        return enter(log)

    monkeypatch.setattr(ProvenanceLog, "__enter__", publish_then_open)
    with pytest.raises(LogError, match="shorter than checkpoint seq 2"):
        with MemoryGateway(
            log_path,
            log_id="lab",
            embedding=embed,
            index=index,
            key_path=key_path,
            checkpoints=operator,
        ):
            pytest.fail("recovery used the older checkpoint")
    assert log_path.read_bytes() == damaged
