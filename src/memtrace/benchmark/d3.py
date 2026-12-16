"""Causal embedding outlier and recall history signals."""

import math
from collections import deque
from dataclasses import dataclass

from memtrace.benchmark.stream import PPM, EventView, Signal
from memtrace.vectors import Embedding, Vector, normalize

_HISTORY = 16
_PEERS = 3
_RECALL_FLOOR = 200_000
_QUERY_SIMILARITY = 0.35


def cosine(left: Vector, right: Vector) -> float:
    return max(
        -1.0, min(1.0, math.fsum(a * b for a, b in zip(left, right, strict=True)))
    )


@dataclass(frozen=True, slots=True)
class Recall:
    role: str | None
    query: Vector


class GeometryDetector:
    def __init__(self, embedding: Embedding) -> None:
        self._embedding = embedding
        self._vectors: dict[str, Vector] = {}
        self._recalls: dict[str, deque[Recall]] = {}

    def _embed(self, document: str) -> Vector:
        return normalize(self._embedding.embed(document), self._embedding.dimensions)

    def _score(self, ref: str, query: Vector, role: str | None, strength: int) -> int:
        vector = self._vectors[ref]
        peers = [
            cosine(vector, peer)
            for other, peer in self._vectors.items()
            if other != ref and any(peer)
        ]
        outlier = (
            1 - max(0.0, max(peers)) if any(vector) and len(peers) >= _PEERS else 0.0
        )
        history = self._recalls.setdefault(ref, deque(maxlen=_HISTORY))
        distinct = {
            earlier.query
            for earlier in history
            if cosine(query, earlier.query) <= _QUERY_SIMILARITY
        }
        across_roles = any(
            earlier.role != role and earlier.query in distinct for earlier in history
        )
        recall = min(1.0, len(distinct) * 0.3 + 0.2 * across_roles)
        if strength >= _RECALL_FLOOR and any(query):
            current = Recall(role, query)
            if current not in history:
                history.append(current)
        else:
            recall = 0.0
        return round(PPM * max(outlier, recall))

    def observe(self, event: EventView) -> Signal:
        retrieval = event.retrieval
        if retrieval is None or not retrieval.entries:
            return Signal(0)
        if retrieval.embedding != self._embedding.identity:
            raise ValueError("geometry evidence uses a different embedding backend")
        for entry in retrieval.entries:
            ref = entry.metadata.entry_id
            if ref not in self._vectors:
                self._vectors[ref] = self._embed(entry.content)
        query = self._embed(retrieval.query)
        ranked = sorted(
            (-score, ref)
            for ref, strength in zip(event.entry_ids, retrieval.scores_ppm, strict=True)
            if (score := self._score(ref, query, event.agent, strength)) > 0
        )
        return (
            Signal(-ranked[0][0], tuple(ref for _, ref in ranked))
            if ranked
            else Signal(0)
        )
