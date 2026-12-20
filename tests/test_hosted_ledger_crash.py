import subprocess
import sys
import threading
import time
from pathlib import Path
from queue import Queue

import pytest

from memtrace.hosted import FakeProvider, Request
from memtrace.hosted_ledger import Ledger, Pricing
from memtrace.hosted_session import HostedSession
from memtrace.log import LogFile, WriterLocked


class SimulatedCrash(Exception):
    pass


def read_after_kill(path: Path) -> int:
    deadline = time.monotonic() + 3
    while True:
        try:
            return Ledger(path, 100).spent()
        except WriterLocked:
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.02)


class CrashAfterFlush(LogFile):
    def flush(self) -> None:
        super().flush()
        raise SimulatedCrash


class CrashAfterSync(LogFile):
    def fsync(self) -> None:
        super().fsync()
        raise SimulatedCrash


def test_simulated_crash_after_intent_sync_preserves_reservation(
    tmp_path: Path,
) -> None:
    path = tmp_path / "ledger"
    Ledger(path, 100).reserve("first", 10)
    provider = FakeProvider({"kind": "done"})
    session = HostedSession(
        tmp_path / "records",
        expected_revision="fake-v1",
        mode="record",
        provider=provider,
        ledger=Ledger(path, 100, file_factory=CrashAfterSync),
        pricing=Pricing.load(
            Path(__file__).with_name("fixtures") / "hosted-fake-pricing.toml"
        ),
    )
    request = Request("fake", "fake-model", "0", "1", 10, 1, (), (), (), "trial")
    with pytest.raises(SimulatedCrash):
        session.request(request, input_bound=5)
    assert provider.sends == 0
    assert Ledger(path, 100).spent() == 50


def test_unsynced_reconciliation_loss_preserves_full_reservation(
    tmp_path: Path,
) -> None:
    path = tmp_path / "ledger"
    ledger = Ledger(path, 100)
    ledger.reserve("first", 80)
    durable = path.stat().st_size
    crashing = Ledger(path, 100, file_factory=CrashAfterFlush)
    with pytest.raises(SimulatedCrash):
        crashing.reconcile("first", 10)
    with path.open("r+b") as stream:
        stream.truncate(durable)
    assert ledger.spent() == 80


def _worker(path: Path, phase: str) -> None:
    def pause() -> None:
        print(phase, flush=True)
        sys.stdin.readline()

    session = HostedSession(
        path.parent / "recordings",
        expected_revision="fake-v1",
        mode="record",
        provider=FakeProvider(
            {"kind": "done"}, on_send=pause if phase == "sent" else None
        ),
        ledger=Ledger(path, 100),
        pricing=Pricing.load(
            Path(__file__).with_name("fixtures") / "hosted-fake-pricing.toml"
        ),
        on_reserved=pause if phase == "reserved" else None,
    )
    request = Request("fake", "fake-model", "0", "1", 10, 1, (), (), (), "trial")
    session.request(request, input_bound=25)


class PauseDuringReconciliation(LogFile):
    def flush(self) -> None:
        super().flush()
        print("reconciling", flush=True)
        sys.stdin.readline()


def _reconcile_worker(path: Path) -> None:
    Ledger(path, 100, file_factory=PauseDuringReconciliation).reconcile("first", 10)


@pytest.mark.parametrize("phase", ("reserved", "sent"))
def test_process_killed_after_durable_intent_before_response(
    tmp_path: Path, phase: str
) -> None:
    path = tmp_path / "ledger"
    with subprocess.Popen(
        [sys.executable, __file__, str(path), phase],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
    ) as process:
        assert process.stdout is not None
        pipe = process.stdout
        messages: Queue[str] = Queue()
        thread = threading.Thread(
            target=lambda: messages.put(pipe.readline().strip()), daemon=True
        )
        thread.start()
        try:
            assert messages.get(timeout=15) == phase
        finally:
            process.kill()
            process.wait(timeout=10)
            thread.join(timeout=10)
    assert read_after_kill(path) == 80


def test_process_killed_during_reconciliation(tmp_path: Path) -> None:
    path = tmp_path / "ledger"
    Ledger(path, 100).reserve("first", 80)
    with subprocess.Popen(
        [sys.executable, __file__, str(path), "reconcile"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
    ) as process:
        assert process.stdout is not None
        pipe = process.stdout
        messages: Queue[str] = Queue()
        thread = threading.Thread(
            target=lambda: messages.put(pipe.readline().strip()), daemon=True
        )
        thread.start()
        try:
            assert messages.get(timeout=15) == "reconciling"
        finally:
            process.kill()
            process.wait(timeout=10)
            thread.join(timeout=10)
    assert read_after_kill(path) in (10, 80)


def test_parallel_reservations_cannot_overspend(tmp_path: Path) -> None:
    path = tmp_path / "ledger"
    ready = threading.Barrier(2)
    successes: list[str] = []

    def reserve(key: str) -> None:
        ready.wait()
        try:
            Ledger(path, 100).reserve(key, 80)
            successes.append(key)
        except (ValueError, WriterLocked):
            pass

    threads = [threading.Thread(target=reserve, args=(str(n),)) for n in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=10)
        assert not thread.is_alive()
    assert len(successes) == 1
    assert Ledger(path, 100).spent() == 80


def test_mismatched_budget_fails_closed(tmp_path: Path) -> None:
    path = tmp_path / "ledger"
    Ledger(path, 100).reserve("a", 80)
    with pytest.raises(ValueError, match="budget"):
        Ledger(path, 200).reserve("b", 80)


def test_partial_final_record_fails_closed(tmp_path: Path) -> None:
    path = tmp_path / "ledger"
    Ledger(path, 100).reserve("a", 80)
    with path.open("ab") as output:
        output.write(b'{"kind":')
    with pytest.raises(ValueError, match="incomplete"):
        Ledger(path, 100).spent()


if __name__ == "__main__":
    if sys.argv[2] == "reconcile":
        _reconcile_worker(Path(sys.argv[1]))
    else:
        _worker(Path(sys.argv[1]), sys.argv[2])
