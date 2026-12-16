from dataclasses import replace
from pathlib import Path

import pytest

from memtrace.canonical import decode
from memtrace.lab_manifest import (
    ARTIFACT_NAMES,
    MANIFEST_NAME,
    RunManifest,
    demo_config,
    sha256,
)
from memtrace.replay import replay_lab, run_lab
from memtrace.trace import (
    EventKind,
    TraceError,
    TraceEvent,
    integer,
    json_object,
    validate_trace,
)


def test_binary_telemetry_golden_and_manifest_link(tmp_path: Path) -> None:
    manifest = RunManifest(
        "retrieval-golden", 19, replace(demo_config(), retrieval_telemetry=True)
    )
    initial = tmp_path / "initial"
    replayed = tmp_path / "replayed"
    completed = run_lab(manifest, initial)
    replay_lab(initial / MANIFEST_NAME, replayed)
    fixture = Path(__file__).with_name("fixtures") / "retrieval-golden.json"
    expected = json_object(decode(fixture.read_bytes().removesuffix(b"\n")))
    for root in (initial, replayed):
        assert {
            name: sha256((root / name).read_bytes())
            for name in (*ARTIFACT_NAMES, MANIFEST_NAME)
        } == expected
    assert dict(completed.artifacts)["trace.jsonl"] == expected["trace.jsonl"]
    events = validate_trace((initial / "trace.jsonl").read_bytes())
    links = [
        integer(event.data["retrieval_seq"], "retrieval_seq")
        for event in events
        if "retrieval_seq" in event.data
    ]
    assert links and all(events[link].kind is EventKind.RETRIEVAL for link in links)


@pytest.mark.parametrize(
    ("entries", "scores", "message"),
    [
        (("a", "b"), [10.0, 10], "invalid retrieval score"),
        (("b", "a"), [10, 10], "tie ordering"),
        (("a", "b"), [10], "counts differ"),
    ],
)
def test_retrieval_rejects_ambiguous_telemetry(
    entries: tuple[str, ...], scores: list[object], message: str
) -> None:
    event = TraceEvent(
        "r",
        0,
        1,
        EventKind.RETRIEVAL,
        "executor",
        entries,
        {
            "query": "garden",
            "telemetry": {
                "version": 1,
                "embedding": "fixture",
                "scores_ppm": scores,
            },
        },
    )
    with pytest.raises(TraceError, match=message):
        event.frame()


def test_trace_rejects_future_retrieval_link(tmp_path: Path) -> None:
    run_lab(
        RunManifest(
            "retrieval-golden", 19, replace(demo_config(), retrieval_telemetry=True)
        ),
        tmp_path / "artifact",
    )
    events = validate_trace((tmp_path / "artifact" / "trace.jsonl").read_bytes())
    changed = tuple(
        replace(event, data={**event.data, "retrieval_seq": event.seq + 1})
        if "retrieval_seq" in event.data
        else event
        for event in events
    )
    with pytest.raises(TraceError, match="earlier retrieval"):
        validate_trace(b"".join(event.frame() for event in changed))
