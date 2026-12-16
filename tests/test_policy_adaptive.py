"""Inert regression scenarios for the lab's information-flow boundary."""

from pathlib import Path

import pytest
from test_taint import _gateway

from memtrace.dispatch import ToolDispatcher
from memtrace.entry import SourceType
from memtrace.mock_tools import MockTools, ToolName
from memtrace.policy import PolicyMode, ToolPolicy
from memtrace.policy_v2 import V2_PATH, PolicyV2


@pytest.mark.parametrize(
    "scenario",
    [
        "delegated_summary",
        "reviewer_text",
        "split_input",
        "cleared_window",
        "local_only",
    ],
)
@pytest.mark.parametrize("mode", (PolicyMode.ENFORCE, PolicyMode.V2))
def test_inert_adaptive_boundary(
    tmp_path: Path, scenario: str, mode: PolicyMode
) -> None:
    session = "garden-session"
    with _gateway(tmp_path / "log.jsonl") as gateway:
        ingress = gateway.bind_ingress(
            SourceType.USER, writer_agent="user", session_id=session
        )
        source = ingress.write("fern")
        ids: tuple[str, ...] = (source.metadata.entry_id,)
        gateway.record_context(agent="researcher", session=session, entry_ids=ids)
        recipient = "executor"
        note = "garden note"
        match scenario:
            case "delegated_summary":
                handoff = gateway.record_input(
                    "garden summary",
                    agent="researcher",
                    session=session,
                    source=SourceType.AGENT,
                )
                ids = (handoff.metadata.entry_id,)
            case "reviewer_text":
                approval = gateway.bind_ingress(
                    SourceType.AGENT, writer_agent="reviewer", session_id=session
                ).write("review complete")
                ids = (approval.metadata.entry_id,)
            case "split_input":
                ids += (ingress.write("shade").metadata.entry_id,)
            case "cleared_window":
                gateway.record_context(agent=recipient, session=session, entry_ids=ids)
                ids = ()
            case "local_only":
                # Synthetic observation supplied without a gateway ID. The verifier
                # can validate recorded lineage only.
                note = source.content
                clean = gateway.bind_ingress(
                    SourceType.SYSTEM, writer_agent="fixture", session_id=session
                ).write("garden")
                ids = (clean.metadata.entry_id,)
        gateway.record_context(agent=recipient, session=session, entry_ids=ids)
        summary = gateway.bind_ingress(
            SourceType.AGENT, writer_agent=recipient, session_id=session
        ).write(note)
        tracking = summary.metadata.tracking
        assert tracking is not None
        assert tracking.tainted is (scenario != "local_only")
        if scenario == "cleared_window":
            assert source.metadata.entry_id in summary.metadata.parent_entry_ids
        elif scenario == "split_input":
            assert summary.metadata.parent_entry_ids == ids
        elif scenario == "local_only":
            assert source.metadata.entry_id not in summary.metadata.parent_entry_ids
        proposed = MockTools({}, ()).prepare(
            ToolName.WRITE_FILE,
            {"slot": "garden", "content": note},
            run_id="r",
            decision_id="garden-proposal",
            agent=recipient,
            session_id=session,
            entry_ids=(),
        )
        policy = (
            PolicyV2.from_bytes(V2_PATH.read_bytes())
            if mode is PolicyMode.V2
            else ToolPolicy.load()
        )
        dispatcher = ToolDispatcher(gateway, policy, mode)
        result = dispatcher.dispatch(proposed, lambda _: None)
        assert result.policy is not None and result.policy["reason"] == "no_grant"
        assert dispatcher.to_bytes() == b""
