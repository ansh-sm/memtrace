from pathlib import Path

from memtrace.entry import SourceType
from memtrace.gateway import MemoryGateway
from memtrace.runtime import LogicalClock, SeededIdGenerator
from memtrace.signing import GatewayKey
from memtrace.vectors import FixedTfidf, InMemoryVectorStore
from memtrace.verify import verify_log


def test_injected_gateway_clock_and_ids_reproduce_signed_bytes(tmp_path: Path) -> None:
    key_path = tmp_path / "keys" / "gateway.key"
    key = GatewayKey.generate(key_path)
    logs: list[bytes] = []
    for name in ("first", "second"):
        directory = tmp_path / name
        directory.mkdir()
        path = directory / "memory.jsonl"
        expected = SeededIdGenerator(19)
        with MemoryGateway(
            path,
            log_id="fixture",
            embedding=FixedTfidf(("garden",)),
            index=InMemoryVectorStore(),
            key_path=key_path,
            clock=LogicalClock(),
            id_generator=SeededIdGenerator(19),
        ) as gateway:
            handle = gateway.bind_ingress(
                SourceType.AGENT, writer_agent="researcher", session_id="lab"
            )
            first = handle.write("garden")
            second = handle.write(
                "garden again", parent_entry_ids=(first.metadata.entry_id,)
            )
            assert first.metadata.entry_id == expected()
            assert second.metadata.entry_id == expected()
            assert first.metadata.timestamp == "2000-01-01T00:00:00.000000Z"
            assert second.metadata.timestamp == "2000-01-01T00:00:00.000001Z"
        assert (
            verify_log(path, log_id="fixture", public_key=key.public_hex).entries == 2
        )
        logs.append(path.read_bytes())
    assert logs[0] == logs[1]
    assert SeededIdGenerator(20)() != SeededIdGenerator(19)()
