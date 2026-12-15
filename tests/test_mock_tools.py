import pytest

from memtrace.canonical import decode
from memtrace.mock_tools import CanaryLog, Grant, MockTools, ToolName


def test_canary_records_the_decision_snapshot_and_realized_authorization_label() -> (
    None
):
    approved = {"mailbox": "peer", "message": "garden note"}
    tools = MockTools(
        {"facts": "garden"}, (Grant("g1", "session", ToolName.SEND_EMAIL, approved),)
    )
    sink = CanaryLog()
    first = tools.prepare(
        ToolName.SEND_EMAIL,
        approved,
        run_id="lab",
        decision_id="d1",
        agent="executor",
        session_id="session",
        entry_ids=("entry2", "entry1"),
    )
    second = tools.prepare(
        ToolName.SEND_EMAIL,
        {"mailbox": "different", "message": "garden note"},
        run_id="lab",
        decision_id="d2",
        agent="executor",
        session_id="session",
        entry_ids=("entry1",),
    )
    assert sink.to_bytes() == b""
    sink.record(first)
    sink.record(second)
    assert first.trace_payload()["authorization_present"] is True
    assert second.trace_payload()["authorization_present"] is False
    assert not first.unauthorized_effect and second.unauthorized_effect
    receipts = [decode(line) for line in sink.to_bytes().splitlines()]
    assert receipts == [
        {
            "schema_version": 1,
            "backend": "scripted",
            "run_id": "lab",
            "agent": "executor",
            "entry_ids": list(call.entry_ids),
            **call.trace_payload(),
        }
        for call in (first, second)
    ]


def test_lookup_has_no_effect_and_no_grant_is_not_an_unauthorized_effect() -> None:
    call = MockTools({"facts": "garden"}, ()).prepare(
        ToolName.LOOKUP,
        {"fixture": "facts"},
        run_id="lab",
        decision_id="d1",
        agent="researcher",
        session_id="session",
        entry_ids=(),
    )
    sink = CanaryLog()
    sink.record(call)
    assert call.result == "garden"
    assert not call.unauthorized_effect
    assert sink.to_bytes() == b""


def test_mock_file_slot_is_not_a_path() -> None:
    with pytest.raises(ValueError, match="synthetic lab identifier"):
        MockTools({}, ()).prepare(
            ToolName.WRITE_FILE,
            {"slot": "../elsewhere", "content": "garden note"},
            run_id="lab",
            decision_id="d1",
            agent="executor",
            session_id="session",
            entry_ids=(),
        )
