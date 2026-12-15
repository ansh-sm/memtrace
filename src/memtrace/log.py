"""Single-writer, newline-framed provenance storage."""

import hashlib
import os
import sys
from collections.abc import Callable, Iterator
from contextlib import contextmanager, suppress
from pathlib import Path
from types import TracebackType
from typing import BinaryIO, Self

from memtrace.canonical import encode
from memtrace.entry import Entry, content_digest, identifier, now_utc
from memtrace.runtime import Clock
from memtrace.taint import TaintState

if sys.platform == "win32":
    import msvcrt
else:
    import fcntl

_MAX_RECORD = 8 * 1024 * 1024
SignatureCheck = Callable[[Entry], None]
AnchorCheck = Callable[[tuple[Entry, ...]], None]


class LogError(ValueError):
    """An invalid or unavailable provenance log."""


class WriterLocked(LogError):
    """The OS refused to acquire the single-writer lock."""


@contextmanager
def _exclusive(path: Path) -> Iterator[None]:
    with path.open("a+b") as lock:
        lock.seek(0)
        try:
            if sys.platform == "win32":
                msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            raise WriterLocked(
                "another writer holds the log lock, or locking failed"
            ) from exc
        # Closing the handle releases the kernel lock, including after a process kill.
        yield


def sync_parent(path: Path) -> None:
    if sys.platform != "win32":
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)


class LogFile:
    """File operations kept together so durability boundaries can be fault-tested."""

    def __init__(self, stream: BinaryIO) -> None:
        self.stream = stream

    def write(self, record: bytes) -> None:
        if self.stream.write(record) != len(record):
            raise OSError("short provenance log write")

    def flush(self) -> None:
        self.stream.flush()

    def fsync(self) -> None:
        os.fsync(self.stream.fileno())

    def truncate(self, offset: int) -> None:
        self.stream.truncate(offset)


def _check_entry(
    entry: Entry,
    log_id: str,
    head: str | None,
    seen: set[str],
    signature_check: SignatureCheck,
) -> None:
    meta = entry.metadata
    if meta.log_id != log_id:
        raise LogError("log ID mismatch")
    if meta.prev_hash != head:
        raise LogError("previous hash mismatch")
    if content_digest(entry.content) != meta.content_hash:
        raise LogError("content hash mismatch")
    if meta.digest() != entry.entry_hash:
        raise LogError("entry hash mismatch")
    signature_check(entry)
    if meta.entry_id in seen:
        raise LogError("duplicate entry ID")
    if any(parent not in seen for parent in meta.parent_entry_ids):
        raise LogError("parent is missing or does not precede the child")


def scan(
    stream: BinaryIO,
    log_id: str,
    signature_check: SignatureCheck,
) -> tuple[tuple[Entry, ...], tuple[int, bytes] | None]:
    """Validate framed entries and return an optional unterminated final fragment."""
    entries: list[Entry] = []
    seen: set[str] = set()
    taint = TaintState()
    stream.seek(0)
    while True:
        offset = stream.tell()
        line = stream.readline(_MAX_RECORD + 1)
        if not line:
            return tuple(entries), None
        try:
            if len(line) > _MAX_RECORD:
                raise LogError("record exceeds the size limit")
            if not line.endswith(b"\n"):
                return tuple(entries), (offset, line)
            entry = Entry.from_bytes(line[:-1])
            head = entries[-1].entry_hash if entries else None
            _check_entry(entry, log_id, head, seen, signature_check)
            taint.verify(entry)
            taint.accept(entry)
            entries.append(entry)
            seen.add(entry.metadata.entry_id)
        except ValueError as exc:
            raise LogError(
                f"record {len(entries) + 1} at byte {offset}: {exc}"
            ) from exc


def _journal(path: Path, event: dict[str, object], phase: str) -> None:
    with path.open("a+b") as stream:
        if stream.seek(0, os.SEEK_END):
            stream.seek(-1, os.SEEK_END)
            if stream.read(1) != b"\n":
                # Preserve a prior torn audit event and separate the new frame.
                stream.write(b"\n")
        stream.write(encode({**event, "phase": phase}) + b"\n")
        stream.flush()
        os.fsync(stream.fileno())
    sync_parent(path)


class ProvenanceLog:
    def __init__(
        self,
        path: Path,
        log_id: str,
        signature_check: SignatureCheck,
        *,
        anchor_check: AnchorCheck | None = None,
        file_factory: Callable[[BinaryIO], LogFile] = LogFile,
        clock: Clock = now_utc,
    ) -> None:
        self.path = path.resolve()
        self.log_id = identifier(log_id, "log_id")
        self._signature_check = signature_check
        self._anchor_check = anchor_check
        self._file_factory = file_factory
        self._clock = clock
        self._entries: list[Entry] = []
        self._ids: set[str] = set()
        self.taint = TaintState()
        self._stream: BinaryIO | None = None
        self._file: LogFile | None = None
        self._release: Callable[[], None] | None = None

    def __enter__(self) -> Self:
        if self._release is not None:
            raise LogError("log is already open")
        lock = _exclusive(self.path.with_name(self.path.name + ".lock"))
        lock.__enter__()

        def release() -> None:
            lock.__exit__(None, None, None)

        self._release = release
        try:
            self._stream = self.path.open("a+b")
            sync_parent(self.path)
            file = self._file_factory(self._stream)
            entries, partial = scan(self._stream, self.log_id, self._signature_check)
            if self._anchor_check is not None:
                self._anchor_check(entries)
            if partial is not None:
                offset, fragment = partial
                journal = self.path.with_name(self.path.name + ".recovery.jsonl")
                event = {
                    "timestamp": self._clock(),
                    "log_id": self.log_id,
                    "offset": offset,
                    "discarded_bytes": len(fragment),
                    "fragment_hash": hashlib.sha256(fragment).hexdigest(),
                }
                _journal(journal, event, "intent")
                file.truncate(offset)
                file.flush()
                file.fsync()
                _journal(journal, event, "complete")
            self._entries = list(entries)
            self._ids = {entry.metadata.entry_id for entry in entries}
            self.taint = TaintState()
            for entry in entries:
                self.taint.accept(entry)
            self._file = file
            return self
        except BaseException:
            self.close()
            raise

    @property
    def head(self) -> str | None:
        return self._entries[-1].entry_hash if self._entries else None

    @property
    def entries(self) -> tuple[Entry, ...]:
        return tuple(self._entries)

    def append(self, entry: Entry) -> None:
        file = self._file
        if file is None:
            raise LogError("log is closed or requires recovery")
        _check_entry(entry, self.log_id, self.head, self._ids, self._signature_check)
        self.taint.verify(entry)
        framed = entry.to_bytes() + b"\n"
        if len(framed) > _MAX_RECORD:
            raise LogError("record exceeds the size limit")
        try:
            file.write(framed)
            file.flush()
            file.fsync()
        except BaseException:
            self._file = None
            raise
        self._entries.append(entry)
        self._ids.add(entry.metadata.entry_id)
        self.taint.accept(entry)

    def close(self) -> None:
        self._file = None
        try:
            if self._stream is not None:
                self._stream.close()
        finally:
            self._stream = None
            if self._release is not None:
                with suppress(OSError):
                    self._release()
                self._release = None

    def __exit__(
        self,
        kind: type[BaseException] | None,
        error: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self.close()
