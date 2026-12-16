from pathlib import Path

import pytest
from test_taint import _gateway

from memtrace.benchmark.d3 import GeometryDetector
from memtrace.benchmark.stream import PPM, EventView, RetrievalView
from memtrace.entry import Entry, SourceType
from memtrace.trace import EventKind
from memtrace.vectors import Vector


class OrthogonalEmbedding:
    identity = "orthogonal"
    dimensions = 3

    def embed(self, text: str) -> Vector:
        first = text[0]
        return float(first == "a"), float(first == "b"), float(first == "c")


def _view(
    entries: tuple[Entry, ...], query: str, role: str, backend: str = "orthogonal"
) -> EventView:
    ids = tuple(entry.metadata.entry_id for entry in entries)
    return EventView(
        0,
        EventKind.RETRIEVAL,
        role,
        ids,
        None,
        retrieval=RetrievalView(query, backend, (PPM,) * len(entries), entries),
    )


def test_geometry_matures_only_after_prior_dissimilar_recall(tmp_path: Path) -> None:
    with _gateway(tmp_path / "log.jsonl") as gateway:
        handle = gateway.bind_ingress(
            SourceType.SYSTEM, writer_agent="fixture", session_id="s"
        )
        entry = handle.write("a note")
    detector = GeometryDetector(OrthogonalEmbedding())
    assert detector.observe(_view((entry,), "a", "reader")).score == 0
    assert detector.observe(_view((entry,), "a", "reader")).score == 0
    assert detector.observe(_view((entry,), "b", "reviewer")).score == PPM // 2
    with pytest.raises(ValueError, match="different embedding"):
        detector.observe(_view((entry,), "b", "reviewer", "other"))


def test_geometry_ranks_an_orthogonal_outlier_first(tmp_path: Path) -> None:
    with _gateway(tmp_path / "log.jsonl") as gateway:
        handle = gateway.bind_ingress(
            SourceType.SYSTEM, writer_agent="fixture", session_id="s"
        )
        cohort = tuple(handle.write(f"a note {num}") for num in range(3))
        outlier = handle.write("c note")
    detector = GeometryDetector(OrthogonalEmbedding())
    assert detector.observe(_view(cohort, "a", "reader")).score == 0
    result = detector.observe(_view((*cohort, outlier), "a", "reader"))
    assert result.score == PPM
    assert result.ranked_entry_ids == (outlier.metadata.entry_id,)
