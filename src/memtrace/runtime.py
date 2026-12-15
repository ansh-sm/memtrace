"""Time and identifier providers for gateway ingress."""

import hashlib
from datetime import UTC, datetime, timedelta
from typing import Protocol
from uuid import uuid4

from memtrace.canonical import encode


class Clock(Protocol):
    def __call__(self) -> str: ...


class IdGenerator(Protocol):
    def __call__(self) -> str: ...


def random_entry_id() -> str:
    return uuid4().hex


class LogicalClock:
    """One microsecond per observation from a fixed UTC epoch."""

    def __init__(self) -> None:
        self._tick = 0

    def __call__(self) -> str:
        value = datetime(2000, 1, 1, tzinfo=UTC) + timedelta(microseconds=self._tick)
        self._tick += 1
        return value.isoformat(timespec="microseconds").replace("+00:00", "Z")


class SeededIdGenerator:
    """Stable IDs for a fresh lab run, never a source of private key entropy."""

    def __init__(self, seed: int) -> None:
        self._seed = seed
        self._sequence = 0

    def __call__(self) -> str:
        identity = encode([self._seed, self._sequence])
        self._sequence += 1
        return hashlib.sha256(b"memtrace:lab-entry-id:v1\0" + identity).hexdigest()[:32]
