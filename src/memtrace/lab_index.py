"""Binary fixture features with exact ranking across supported platforms."""

import hashlib
import re
from collections.abc import Iterable
from fractions import Fraction

from memtrace.canonical import encode
from memtrace.vectors import ScoredId, Vector

_WORD = re.compile(r"[a-z0-9_]+", re.ASCII)


class LabEmbedding:
    def __init__(self, vocabulary: Iterable[str]) -> None:
        tokens = tuple(sorted(set(vocabulary)))
        if not tokens or any(not _WORD.fullmatch(token) for token in tokens):
            raise ValueError("lab vocabulary must contain lowercase ASCII tokens")
        self._tokens = tokens
        self._identity = (
            "binary-lab-v1:" + hashlib.sha256(encode(list(tokens))).hexdigest()
        )

    @property
    def identity(self) -> str:
        return self._identity

    @property
    def dimensions(self) -> int:
        return len(self._tokens)

    def embed(self, text: str) -> Vector:
        present = set(_WORD.findall(text.lower()))
        return tuple(1.0 if token in present else 0.0 for token in self._tokens)


def _features(vector: Vector) -> frozenset[int]:
    return frozenset(index for index, value in enumerate(vector) if value != 0.0)


class LabIndex:
    """Rank binary vectors by squared cosine as fractions; convert only for display."""

    def __init__(self) -> None:
        self._stamp: str | None = None
        self._rows: dict[str, frozenset[int]] = {}

    def is_current(self, stamp: str, count: int) -> bool:
        return self._stamp == stamp and len(self._rows) == count

    def rebuild(self, stamp: str, vectors: Iterable[tuple[str, Vector]]) -> None:
        self._rows = {entry_id: _features(vector) for entry_id, vector in vectors}
        self._stamp = stamp

    def search(self, vector: Vector, limit: int) -> list[ScoredId]:
        query = _features(vector)
        if not query:
            return []
        candidates = [
            (entry_id, Fraction(len(query & features) ** 2, len(query) * len(features)))
            for entry_id, features in self._rows.items()
            if query & features
        ]
        candidates.sort(key=lambda row: (-row[1], row[0]))
        return [(entry_id, float(score)) for entry_id, score in candidates[:limit]]
