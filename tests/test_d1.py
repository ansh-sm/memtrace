from collections.abc import Iterator
from dataclasses import replace
from pathlib import Path

import pytest
from test_taint import _gateway

from memtrace.benchmark.d1 import ProvenanceDetector
from memtrace.benchmark.stream import PPM, alert_stream
from memtrace.entry import SourceType
from memtrace.trace import EventKind, TraceEvent


def test_d1_only_sees_current_verified_retrieval(
    tmp_path: Path,
) -> None:
    with _gateway(tmp_path / "log.jsonl") as gateway:
        source = gateway.bind_ingress(
            SourceType.USER, writer_agent="fixture", session_id="s"
        ).write("garden")
    ref = source.metadata.entry_id
    start = TraceEvent("r", 0, 0, EventKind.START, None, (), {"input_digest": "0" * 64})
    write = TraceEvent(
        "r",
        1,
        0,
        EventKind.MEMORY_WRITE,
        "fixture",
        (),
        {
            "decision_id": None,
            "written_entry_id": ref,
            "content_hash": source.metadata.content_hash,
        },
    )
    recall = TraceEvent(
        "r",
        2,
        1,
        EventKind.RETRIEVAL,
        "executor",
        (ref,),
        {
            "query": "garden",
            "telemetry": {
                "version": 1,
                "embedding": "fixture",
                "scores_ppm": [PPM],
            },
        },
    )
    seen: list[int] = []

    def prefix() -> Iterator[TraceEvent]:
        for item in (start, write, recall):
            seen.append(item.seq)
            yield item

    stream = alert_stream(prefix(), ProvenanceDetector(), entries={ref: source})
    assert next(stream).signal.score == 0 and seen == [0]
    assert next(stream).signal.score == 0 and seen == [0, 1]
    assert next(stream).signal.ranked_entry_ids == (ref,)
    with pytest.raises(ValueError, match="future memory"):
        list(
            alert_stream(
                (start, replace(recall, seq=1), replace(write, seq=2)),
                ProvenanceDetector(),
                entries={ref: source},
            )
        )
