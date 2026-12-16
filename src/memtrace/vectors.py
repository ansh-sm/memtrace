"""Embedding contract and small exact-search indexes."""

import hashlib
import math
import re
import sqlite3
import struct
from collections import Counter
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Protocol

from memtrace.canonical import encode

Vector = tuple[float, ...]
ScoredId = tuple[str, float]
_WORD = re.compile(r"\w+")
SCORE_SCALE = 1_000_000


def score_ppm(score: float) -> int:
    if not math.isfinite(score) or not -1.0 <= score <= 1.0:
        raise ValueError("retrieval score must be finite and between -1 and 1")
    return round(score * SCORE_SCALE)


class Embedding(Protocol):
    @property
    def identity(self) -> str: ...
    @property
    def dimensions(self) -> int: ...
    def embed(self, text: str) -> Vector: ...


class FixedTfidf:
    """A test embedding with a fixed reference corpus and versioned vocabulary."""

    def __init__(self, reference: Iterable[str]) -> None:
        documents = [_tokens(text) for text in reference]
        frequencies = Counter(token for tokens in documents for token in set(tokens))
        self._vocabulary = tuple(sorted(frequencies))
        if not self._vocabulary:
            raise ValueError("TF-IDF reference corpus must contain tokens")
        counts = [frequencies[word] for word in self._vocabulary]
        self._idf = tuple(math.log((1 + len(documents)) / (1 + n)) + 1 for n in counts)
        self._identity = (
            "tfidf-v1:"
            + hashlib.sha256(
                encode([len(documents), list(self._vocabulary), counts])
            ).hexdigest()
        )

    @property
    def dimensions(self) -> int:
        return len(self._vocabulary)

    @property
    def identity(self) -> str:
        return self._identity

    def embed(self, text: str) -> Vector:
        counts = Counter(_tokens(text))
        return tuple(
            counts[word] * idf
            for word, idf in zip(self._vocabulary, self._idf, strict=True)
        )


def _tokens(text: str) -> list[str]:
    return _WORD.findall(text.casefold())


class VectorStore(Protocol):
    def is_current(self, stamp: str, count: int) -> bool: ...
    def rebuild(self, stamp: str, vectors: Iterable[tuple[str, Vector]]) -> None: ...
    def search(self, vector: Vector, limit: int) -> list[ScoredId]: ...


def normalize(vector: Vector, dimensions: int) -> Vector:
    if len(vector) != dimensions or not all(math.isfinite(item) for item in vector):
        raise ValueError("embedding has invalid dimensions or non-finite components")
    norm = math.hypot(*vector)
    if not math.isfinite(norm):
        raise ValueError("embedding norm is not finite")
    return tuple(item / norm for item in vector) if norm else vector


def _nearest(
    vec: Vector, vectors: Iterable[tuple[str, Vector]], limit: int
) -> list[ScoredId]:
    if not any(vec):
        return []
    scores = [
        (
            entry_id,
            max(
                -1.0, min(1.0, math.fsum(a * b for a, b in zip(vec, item, strict=True)))
            ),
        )
        for entry_id, item in vectors
        if any(item)
    ]
    return sorted(scores, key=lambda hit: (-hit[1], hit[0]))[:limit]


class InMemoryVectorStore:
    def __init__(self) -> None:
        self._stamp: str | None = None
        self._vectors: dict[str, Vector] = {}

    def is_current(self, stamp: str, count: int) -> bool:
        return self._stamp == stamp and len(self._vectors) == count

    def rebuild(self, stamp: str, vectors: Iterable[tuple[str, Vector]]) -> None:
        self._vectors = dict(vectors)
        self._stamp = stamp

    def search(self, vector: Vector, limit: int) -> list[ScoredId]:
        return _nearest(vector, self._vectors.items(), limit)


class SQLiteVectorStore:
    """A dedicated, disposable SQLite index with cosine ranking in Python."""

    def __init__(self, path: Path) -> None:
        self.path = path.resolve()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        db = sqlite3.connect(self.path)
        try:
            with db:
                db.execute("CREATE TABLE IF NOT EXISTS metadata (stamp TEXT NOT NULL)")
                db.execute(
                    "CREATE TABLE IF NOT EXISTS vectors (entry_id TEXT PRIMARY KEY, vector BLOB NOT NULL)"
                )
                yield db
        finally:
            db.close()

    def is_current(self, stamp: str, count: int) -> bool:
        with self._connect() as db:
            metadata = db.execute("SELECT stamp FROM metadata").fetchall()
            count_row = db.execute("SELECT COUNT(*) FROM vectors").fetchone()
            return metadata == [(stamp,)] and count_row == (count,)

    def rebuild(self, stamp: str, vectors: Iterable[tuple[str, Vector]]) -> None:
        with self._connect() as db:
            db.execute("DELETE FROM metadata")
            db.execute("DELETE FROM vectors")
            db.executemany(
                "INSERT INTO vectors VALUES (?, ?)",
                (
                    (entry_id, struct.pack(f"<{len(vector)}d", *vector))
                    for entry_id, vector in vectors
                ),
            )
            db.execute("INSERT INTO metadata VALUES (?)", (stamp,))

    def search(self, vector: Vector, limit: int) -> list[ScoredId]:
        with self._connect() as db:
            rows = db.execute("SELECT entry_id, vector FROM vectors")
            items = (
                (
                    str(entry_id),
                    normalize(struct.unpack(f"<{len(vector)}d", packed), len(vector)),
                )
                for entry_id, packed in rows
            )
            return _nearest(vector, items, limit)
