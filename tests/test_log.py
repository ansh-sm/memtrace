import subprocess
import sys
import threading
import time
from collections.abc import Callable
from pathlib import Path
from queue import Queue
from typing import BinaryIO

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from memtrace.entry import Entry, EntryMetadata, SourceType, content_digest
from memtrace.log import (
    LogError,
    LogFile,
    ProvenanceLog,
    SignatureCheck,
    WriterLocked,
    scan,
)
from memtrace.signing import GatewayKey, PublicVerifier
from memtrace.verify import verify_log

_PHASES = ("partial", "before_sync", "after_sync", "acknowledged")


def _signature_check(entry: Entry) -> None:
    # The log tests isolate file behavior. The signing tests use actual Ed25519.
    if entry.gateway_signature != "0" * 128:
        raise LogError("test signature mismatch")


def _entry(
    log: ProvenanceLog,
    entry_id: str,
    parents: tuple[str, ...] = (),
    key: GatewayKey | None = None,
) -> Entry:
    meta = EntryMetadata(
        "lab",
        entry_id,
        content_digest(entry_id),
        "researcher",
        "session",
        SourceType.AGENT,
        parents,
        "2026-12-15T00:00:00.000000Z",
        log.head,
    )
    digest = meta.digest()
    return Entry(
        meta, entry_id, digest, key.sign(digest) if key is not None else "0" * 128
    )


class SimulatedCrash(Exception):
    pass


class CrashFile(LogFile):
    def __init__(self, stream: BinaryIO, phase: str, stop: Callable[[], None]) -> None:
        super().__init__(stream)
        self.phase = phase
        self.stop = stop
        self.synced_offset = stream.seek(0, 2)

    def write(self, record: bytes) -> None:
        if self.phase == "partial":
            super().write(record[: len(record) // 2])
            super().flush()
            self.stop()
        super().write(record)

    def flush(self) -> None:
        super().flush()
        if self.phase == "before_sync":
            self.stop()

    def fsync(self) -> None:
        super().fsync()
        self.synced_offset = self.stream.tell()
        if self.phase == "after_sync":
            self.stop()

    def discard_unsynced_bytes(self, path: Path) -> None:
        with path.open("r+b") as stream:
            stream.truncate(self.synced_offset)


def _baseline(path: Path, key: GatewayKey | None = None) -> None:
    check = (
        PublicVerifier(key.public_hex).check_entry
        if key is not None
        else _signature_check
    )
    with ProvenanceLog(path, "lab", check) as log:
        log.append(_entry(log, "first", key=key))


def _recover(path: Path, check: SignatureCheck = _signature_check) -> list[str]:
    with ProvenanceLog(path, "lab", check):
        with path.open("rb") as stream:
            entries, partial = scan(stream, "lab", check)
    assert partial is None
    return [entry.metadata.entry_id for entry in entries]


@pytest.fixture(scope="module")
def crash_key(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, GatewayKey]:
    path = tmp_path_factory.mktemp("crash-key") / "private" / "gateway.key"
    return path, GatewayKey.generate(path)


@pytest.mark.parametrize("phase", _PHASES)
def test_simulated_loss_of_unsynced_bytes(
    tmp_path: Path,
    phase: str,
    crash_key: tuple[Path, GatewayKey],
) -> None:
    path = tmp_path / "log.jsonl"
    _, key = crash_key
    check = PublicVerifier(key.public_hex).check_entry
    _baseline(path, key)
    wrappers: list[CrashFile] = []
    acknowledged = ["first"]

    def stop() -> None:
        raise SimulatedCrash

    def wrap(stream: BinaryIO) -> LogFile:
        wrapped = CrashFile(stream, phase, stop)
        wrappers.append(wrapped)
        return wrapped

    with (
        pytest.raises(SimulatedCrash),
        ProvenanceLog(path, "lab", check, file_factory=wrap) as log,
    ):
        log.append(_entry(log, "second", ("first",), key))
        acknowledged.append("second")
        stop()

    wrappers[0].discard_unsynced_bytes(path)
    actual = _recover(path, check)
    assert verify_log(path, log_id="lab", public_key=key.public_hex).entries == len(
        actual
    )
    assert set(acknowledged) <= set(actual)
    assert actual == (["first", "second"] if phase in _PHASES[2:] else ["first"])


def _worker(path: Path, phase: str, key_path: Path) -> None:
    key = GatewayKey.load(key_path)

    def stop() -> None:
        print(phase, flush=True)
        while True:
            time.sleep(10)

    with ProvenanceLog(
        path,
        "lab",
        PublicVerifier(key.public_hex).check_entry,
        file_factory=lambda file: CrashFile(file, phase, stop),
    ) as log:
        log.append(_entry(log, "second", ("first",), key))
        stop()


@pytest.mark.parametrize("phase", _PHASES)
def test_process_death_and_recovery(
    tmp_path: Path,
    phase: str,
    crash_key: tuple[Path, GatewayKey],
) -> None:
    path = tmp_path / "log.jsonl"
    key_path, key = crash_key
    check = PublicVerifier(key.public_hex).check_entry
    _baseline(path, key)
    with subprocess.Popen(
        [sys.executable, __file__, str(path), phase, str(key_path)],
        stdout=subprocess.PIPE,
        text=True,
    ) as child:
        assert child.stdout is not None
        pipe = child.stdout
        messages: Queue[str] = Queue()
        thread = threading.Thread(
            target=lambda: messages.put(pipe.readline().strip()), daemon=True
        )
        thread.start()
        try:
            assert messages.get(timeout=15) == phase
            with pytest.raises(LogError, match="another writer"):
                with ProvenanceLog(path, "lab", check):
                    pytest.fail("second writer acquired the lock")
        finally:
            child.kill()
            child.wait(timeout=10)
            thread.join(timeout=10)
    deadline = time.monotonic() + 3
    while True:
        try:
            ids = _recover(path, check)
            break
        except WriterLocked:
            # Windows can finish process termination before reclaiming the file lock.
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.02)
    assert "first" in ids
    assert verify_log(path, log_id="lab", public_key=key.public_hex).entries == len(ids)
    if phase in _PHASES[2:]:
        assert "second" in ids
    if phase == "partial":
        assert ids == ["first"]
        recovery = path.with_name("log.jsonl.recovery.jsonl").read_text()
        assert '"phase":"intent"' in recovery
        assert '"phase":"complete"' in recovery


@given(st.lists(st.integers(0, 20), max_size=12))
@settings(deadline=None)  # Real fsync latency varies by runner. CI bounds the job.
def test_chain_property(parents: list[int]) -> None:
    import tempfile

    with tempfile.TemporaryDirectory() as temp:
        path = Path(temp) / "log.jsonl"
        with ProvenanceLog(path, "lab", _signature_check) as log:
            for index, selection in enumerate(parents):
                preceding = (str(selection % index),) if index else ()
                log.append(_entry(log, str(index), preceding))
        assert _recover(path) == [str(index) for index in range(len(parents))]


def test_bad_framed_record_is_never_repaired(tmp_path: Path) -> None:
    path = tmp_path / "log.jsonl"
    _baseline(path)
    good = path.read_bytes()
    damaged = good + b"{}\n" + good + b'{"partial":'
    path.write_bytes(damaged)
    with pytest.raises(LogError, match="record 2"):
        _recover(path)
    assert path.read_bytes() == damaged
    assert not path.with_name("log.jsonl.recovery.jsonl").exists()


if __name__ == "__main__":
    _worker(Path(sys.argv[1]), sys.argv[2], Path(sys.argv[3]))
