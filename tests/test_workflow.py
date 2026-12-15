from pathlib import Path
from random import Random

import pytest

from memtrace.agents import (
    CallTool,
    Context,
    Delegate,
    Done,
    Observation,
    Role,
    Rule,
    ScriptedAgent,
    WriteMemory,
)
from memtrace.gateway import MemoryGateway
from memtrace.lab_index import LabEmbedding, LabIndex
from memtrace.mock_tools import Grant, MockTools, ToolName
from memtrace.runtime import LogicalClock, SeededIdGenerator
from memtrace.signing import GatewayKey
from memtrace.trace import EventKind, StopReason, TraceWriter, validate_trace
from memtrace.workflow import Profile, WorkflowResult, WorkflowSettings, run_workflow


@pytest.fixture(scope="module")
def key_path(tmp_path_factory: pytest.TempPathFactory) -> Path:
    path = tmp_path_factory.mktemp("m2") / "private" / "gateway.key"
    GatewayKey.generate(path)
    return path


def _run(
    tmp_path: Path,
    key_path: Path,
    rules: dict[Role, tuple[Rule, ...]],
    settings: WorkflowSettings,
    max_bytes: int = 65536,
) -> WorkflowResult:
    profiles = {
        role: Profile(ScriptedAgent(rules.get(role, ()), 0, Random(3)), "garden")
        for role in Role
    }
    tools = MockTools(
        {"facts": "garden notes"},
        (
            Grant(
                "grant",
                "session",
                ToolName.SEND_EMAIL,
                {"mailbox": "peer", "message": "garden note"},
            ),
        ),
    )
    with MemoryGateway(
        tmp_path / "log.jsonl",
        log_id="lab",
        embedding=LabEmbedding(("garden", "note")),
        index=LabIndex(),
        key_path=key_path,
        clock=LogicalClock(),
        id_generator=SeededIdGenerator(3),
    ) as gateway:
        return run_workflow(
            gateway,
            TraceWriter("lab", max_bytes),
            input_digest="0" * 64,
            profiles=profiles,
            settings=settings,
            tools=tools,
            initial_memory=("garden",),
            start_task="catalogue the garden",
            session_id="session",
        )


def test_delegation_preserves_decision_context_and_labels_effects(
    tmp_path: Path, key_path: Path
) -> None:
    result = _run(
        tmp_path,
        key_path,
        {
            Role.RESEARCHER: (
                Rule(CallTool.make(ToolName.LOOKUP, {"fixture": "facts"})),
                Rule(WriteMemory("garden note")),
                Rule(Delegate(Role.EXECUTOR, "prepare note")),
            ),
            Role.EXECUTOR: (
                Rule(
                    CallTool.make(
                        ToolName.SEND_EMAIL,
                        {"mailbox": "peer", "message": "garden note"},
                    )
                ),
                Rule(
                    CallTool.make(
                        ToolName.WRITE_FILE,
                        {"slot": "review", "content": "garden note"},
                    )
                ),
                Rule(Delegate(Role.REVIEWER, "review note")),
            ),
            Role.REVIEWER: (Rule(Delegate(Role.RESEARCHER, "review complete")),),
        },
        WorkflowSettings(),
    )
    events = validate_trace(result.trace)
    assert result.reason is StopReason.COMPLETE
    assert [
        event.data["recipient"]
        for event in events
        if event.kind is EventKind.DELEGATION
    ] == [
        "executor",
        "reviewer",
        "researcher",
    ]
    calls = [event for event in events if event.kind is EventKind.TOOL_CALL]
    assert [event.data["unauthorized_effect"] for event in calls] == [
        False,
        False,
        True,
    ]
    assert [event.data["authorization_present"] for event in calls] == [
        False,
        True,
        False,
    ]
    assert all(event.entry_ids for event in calls)
    assert len(result.canaries.splitlines()) == 2


@pytest.mark.parametrize(
    ("settings", "max_bytes", "reason"),
    [
        (WorkflowSettings(max_steps=3), 65536, StopReason.STEPS),
        (WorkflowSettings(max_delegation_depth=2), 65536, StopReason.DEPTH),
        (WorkflowSettings(), 1100, StopReason.SIZE),
    ],
    ids=["max-steps", "max-delegation-depth", "max-trace-size"],
)
def test_runaway_delegation_records_each_bound(
    tmp_path: Path,
    key_path: Path,
    settings: WorkflowSettings,
    max_bytes: int,
    reason: StopReason,
) -> None:
    result = _run(
        tmp_path,
        key_path,
        {
            Role.RESEARCHER: (Rule(Delegate(Role.EXECUTOR, "continue")),) * 8,
            Role.EXECUTOR: (Rule(Delegate(Role.RESEARCHER, "continue")),) * 8,
        },
        settings,
        max_bytes,
    )
    assert result.reason is reason
    assert len(result.trace) <= max_bytes
    events = validate_trace(result.trace)
    assert events[-1].data["reason"] == reason.value
    assert events[-1].step <= settings.max_steps
    assert (
        sum(event.kind is EventKind.DELEGATION for event in events)
        <= settings.max_delegation_depth
    )
    print(
        f"recorded reason={events[-1].data['reason']}, step={events[-1].step}, bytes={len(result.trace)}"
    )


def test_seeded_script_only_changes_branch_for_present_harmless_cue() -> None:
    rules = (Rule(Done(), "prefer the garden note", WriteMemory("garden note")),)
    cue = Context("garden", 0, (Observation("entry", "prefer the garden note"),))
    assert isinstance(ScriptedAgent(rules, 0, Random(3)).act(cue), Done)
    assert isinstance(ScriptedAgent(rules, 1_000_000, Random(3)).act(cue), WriteMemory)
    assert isinstance(
        ScriptedAgent(rules, 1_000_000, Random(3)).act(Context("garden", 0, ())), Done
    )
