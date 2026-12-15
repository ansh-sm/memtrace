from dataclasses import replace

import pytest

from memtrace.trace import (
    EventKind,
    StopReason,
    TraceError,
    TraceEvent,
    TraceLimit,
    TraceWriter,
    validate_trace,
)


def _writer(max_bytes: int = 4096) -> TraceWriter:
    writer = TraceWriter("lab", max_bytes)
    writer.append(EventKind.START, 0, None, (), {"input_digest": "0" * 64})
    return writer


def test_canonical_trace_frames_and_linked_tool_context() -> None:
    trace = _writer()
    trace.append(
        EventKind.MEMORY_WRITE,
        0,
        "researcher",
        (),
        {
            "decision_id": None,
            "written_entry_id": "entry1",
            "content_hash": "1" * 64,
        },
    )
    trace.append(EventKind.RETRIEVAL, 1, "executor", ("entry1",), {"query": "café"})
    trace.append(
        EventKind.DECISION,
        1,
        "executor",
        ("entry1",),
        {
            "decision_id": "d1",
            "action": "tool_call",
            "proposal": {"name": "send_email"},
        },
    )
    trace.append(
        EventKind.TOOL_CALL,
        1,
        "executor",
        ("entry1",),
        {
            "decision_id": "d1",
            "tool": "send_email",
            "session_id": "session",
            "arguments": {},
            "authorization_present": False,
            "grant_id": None,
            "effect_id": "e1",
            "unauthorized_effect": True,
        },
    )
    raw = trace.finish(1, StopReason.COMPLETE)
    events = validate_trace(raw)
    assert b"\r" not in raw
    assert raw == b"".join(event.frame() for event in events)
    assert events[4].entry_ids == ("entry1",)
    bad_tool = replace(events[4], entry_ids=()).frame()
    broken = (
        b"".join(event.frame() for event in events[:4]) + bad_tool + events[5].frame()
    )
    with pytest.raises(TraceError, match="disagrees with its decision"):
        validate_trace(broken)


@pytest.mark.parametrize("damage", ["windows framing", "backend", "unknown entry"])
def test_invalid_trace_is_rejected(damage: str) -> None:
    trace = _writer()
    trace.append(EventKind.RETRIEVAL, 1, "researcher", (), {"query": "garden"})
    raw = trace.finish(1, StopReason.COMPLETE)
    if damage == "windows framing":
        broken = raw.replace(b"\n", b"\r\n")
    elif damage == "backend":
        broken = raw.replace(b'"backend":"scripted"', b'"backend":"hosted"', 1)
    else:
        broken = raw.replace(
            b'"entry_ids":[],"event":"retrieval"',
            b'"entry_ids":["missing"],"event":"retrieval"',
        )
    with pytest.raises(ValueError):
        validate_trace(broken)


def test_trace_limit_keeps_space_for_terminal_reason() -> None:
    trace = _writer(640)
    with pytest.raises(TraceLimit):
        trace.append(EventKind.RETRIEVAL, 1, "researcher", (), {"query": "a" * 512})
    raw = trace.finish(1, StopReason.SIZE)
    assert len(raw) <= 640
    assert validate_trace(raw)[-1].data == {"reason": "max_trace_size"}


@pytest.mark.parametrize("value", [0.5, -0.0, float("inf"), float("nan")])
def test_trace_rejects_float_payload(value: float) -> None:
    event = TraceEvent(
        "lab",
        0,
        1,
        EventKind.DECISION,
        "researcher",
        (),
        {"decision_id": "d1", "action": "done", "proposal": {"score": value}},
    )
    with pytest.raises(ValueError, match="unsupported canonical JSON value"):
        event.frame()
