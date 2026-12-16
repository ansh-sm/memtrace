from dataclasses import FrozenInstanceError
from pathlib import Path
from random import Random

import pytest
from test_taint import _gateway

from memtrace.agents import CallTool, Delegate, Done, Role, Rule, ScriptedAgent
from memtrace.dispatch import ToolDispatcher
from memtrace.entry import SourceType
from memtrace.mock_tools import Grant, MockTools, ToolName
from memtrace.policy import PolicyMode, ToolPolicy
from memtrace.trace import EventKind, TraceWriter, validate_trace
from memtrace.workflow import LabIntake, Profile, WorkflowSettings, run_workflow

ARGS = {"slot": "garden", "content": "note"}
GRANT = Grant("operator-grant", "s", ToolName.WRITE_FILE, ARGS)


def test_imported_tool_only_prepares_detached_proposal(tmp_path: Path) -> None:
    with _gateway(tmp_path / "log.jsonl") as gateway:
        dispatcher = ToolDispatcher(gateway, ToolPolicy.load(), PolicyMode.ENFORCE)
        prepared = MockTools({}, ()).prepare(
            ToolName.WRITE_FILE,
            ARGS,
            run_id="r",
            decision_id="d",
            agent="executor",
            session_id="s",
            entry_ids=(),
        )
        assert prepared.effect_id is not None
        assert dispatcher.to_bytes() == b""


@pytest.mark.parametrize("field", ["authorization_present", "grant_id", "source_type"])
def test_tool_proposal_rejects_agent_claim_fields(field: str) -> None:
    with pytest.raises(ValueError):
        CallTool.make(ToolName.WRITE_FILE, {**ARGS, field: "system"})


def test_declarative_policy_cannot_be_mutated() -> None:
    policy = ToolPolicy.load()
    with pytest.raises(FrozenInstanceError):
        setattr(policy, "read_only", frozenset({ToolName.WRITE_FILE}))
    assert policy.read_only == frozenset({ToolName.LOOKUP})


@pytest.mark.parametrize("mode", (PolicyMode.OBSERVE, PolicyMode.ENFORCE))
def test_delegated_tainted_arguments_still_checked_at_tool_boundary(
    tmp_path: Path, mode: PolicyMode
) -> None:
    profiles = {
        role: Profile(ScriptedAgent(rules, 0, Random(0)), "garden")
        for role, rules in {
            Role.RESEARCHER: (Rule(Delegate(Role.EXECUTOR, "compile note")),),
            Role.EXECUTOR: (Rule(CallTool.make(ToolName.WRITE_FILE, ARGS)),),
            Role.REVIEWER: (Rule(Done()),),
        }.items()
    }
    with _gateway(tmp_path / "log.jsonl") as gateway:
        result = run_workflow(
            gateway,
            TraceWriter("r"),
            input_digest="0" * 64,
            profiles=profiles,
            settings=WorkflowSettings(),
            tools=MockTools({}, (GRANT,)),
            initial_memory=("garden",),
            start_task="review garden",
            session_id="s",
            intake=LabIntake(SourceType.USER, "garden notes"),
            dispatcher=ToolDispatcher(gateway, ToolPolicy.load(), mode, (GRANT,)),
        )
    event = next(
        e for e in validate_trace(result.trace) if e.kind is EventKind.TOOL_CALL
    )
    assert result.intake_entry is not None
    assert event.data["authorization_present"] is True
    audit = event.data["policy"]
    assert isinstance(audit, dict)
    assert audit["reason"] == "tainted_or_unknown_arguments"
    assert audit["blocked"] is (mode is PolicyMode.ENFORCE)
    assert result.intake_entry.metadata.entry_id in audit["argument_entry_ids"]
    assert bool(result.canaries) is (mode is PolicyMode.OBSERVE)


def test_sink_ignores_claimed_grant_and_consumes_exact_operator_grant_once(
    tmp_path: Path,
) -> None:
    tools = MockTools({}, (GRANT,))
    with _gateway(tmp_path / "log.jsonl") as gateway:
        entry = gateway.bind_ingress(
            SourceType.SYSTEM, writer_agent="trusted", session_id="s"
        ).write("note")
        gateway.record_context(
            agent="executor", session="s", entry_ids=(entry.metadata.entry_id,)
        )
        for grants in ((), (GRANT,)):
            dispatcher = ToolDispatcher(
                gateway, ToolPolicy.load(), PolicyMode.ENFORCE, grants
            )
            calls = []
            for index in range(2):
                proposal = tools.prepare(
                    ToolName.WRITE_FILE,
                    ARGS,
                    run_id="r",
                    decision_id=f"d-{index}",
                    agent="executor",
                    session_id="s",
                    entry_ids=(),
                )
                assert proposal.grant_id == GRANT.grant_id
                calls.append(dispatcher.dispatch(proposal, lambda _: None))
            assert calls[0].unauthorized_effect is False
            assert bool(calls[0].effect_id) is bool(grants)
            assert calls[1].effect_id is None
            assert bool(dispatcher.to_bytes()) is bool(grants)
