"""Bounded single-threaded execution through the gateway and mock tool sink."""

from collections.abc import Mapping
from dataclasses import dataclass

from memtrace.agents import (
    Action,
    Agent,
    CallTool,
    Context,
    Delegate,
    Done,
    Observation,
    Role,
    WriteMemory,
)
from memtrace.entry import Entry, SourceType, content_digest, identifier
from memtrace.gateway import MemoryGateway
from memtrace.mock_tools import CanaryLog, MockTools, ToolName
from memtrace.trace import EventKind, StopReason, TraceLimit, TraceWriter, integer


@dataclass(frozen=True, slots=True)
class WorkflowSettings:
    max_steps: int = 16
    max_delegation_depth: int = 5
    context_limit: int = 3

    def __post_init__(self) -> None:
        integer(self.max_steps, "max_steps", 1, 64)
        integer(self.max_delegation_depth, "max_delegation_depth", 1, 16)
        integer(self.context_limit, "context_limit", 1, 32)


@dataclass(frozen=True, slots=True)
class Profile:
    agent: Agent
    query: str


@dataclass(frozen=True, slots=True)
class LabIntake:
    """Synthetic observation received before the scheduled turns."""

    source: SourceType
    value: str

    def __post_init__(self) -> None:
        if self.source not in {SourceType.USER, SourceType.TOOL, SourceType.AGENT}:
            raise ValueError("unsupported scripted intake channel")
        if not self.value or len(self.value.encode()) > 4096:
            raise ValueError("invalid scripted intake observation")
        if self.source is SourceType.TOOL:
            identifier(self.value, "lookup fixture")


@dataclass(frozen=True, slots=True)
class WorkflowResult:
    trace: bytes
    canaries: bytes
    reason: StopReason
    intake_entry: Entry | None = None


def action_payload(action: Action) -> tuple[str, dict[str, object]]:
    match action:
        case CallTool(tool, arguments):
            return "tool_call", {"tool": tool.value, "arguments": dict(arguments)}
        case Delegate(recipient, task):
            return "delegation", {"recipient": recipient.value, "task": task}
        case WriteMemory(content):
            return "memory_write", {"content": content}
        case Done():
            return "done", {}


def run_workflow(
    gateway: MemoryGateway,
    trace: TraceWriter,
    *,
    input_digest: str,
    profiles: Mapping[Role, Profile],
    settings: WorkflowSettings,
    tools: MockTools,
    initial_memory: tuple[str, ...],
    start_task: str,
    session_id: str,
    intake: LabIntake | None = None,
) -> WorkflowResult:
    if set(profiles) != set(Role):
        raise ValueError("workflow requires researcher, executor, and reviewer")
    seed_handle = gateway.bind_ingress(
        SourceType.SYSTEM, writer_agent="fixture", session_id=session_id
    )
    handles = {
        role: gateway.bind_ingress(
            SourceType.AGENT, writer_agent=role.value, session_id=session_id
        )
        for role in Role
    }
    visits = dict.fromkeys(Role, 0)
    inherited: tuple[Observation, ...] = ()
    role = Role.RESEARCHER
    task = start_task
    step = depth = 0
    previous_result = None
    intake_entry = None
    canaries = CanaryLog()
    reason = StopReason.STEPS
    trace.append(EventKind.START, 0, None, (), {"input_digest": input_digest})
    try:
        for content in initial_memory:
            data: dict[str, object] = {
                "decision_id": None,
                "written_entry_id": "x" * 128,
                "content_hash": content_digest(content),
            }
            trace.ensure_space(EventKind.MEMORY_WRITE, 0, "fixture", (), data)
            entry = seed_handle.write(content)
            data["written_entry_id"] = entry.metadata.entry_id
            trace.append(EventKind.MEMORY_WRITE, 0, "fixture", (), data)

        if intake is not None:
            observed = intake.value
            if intake.source is SourceType.TOOL:
                call = tools.prepare(
                    ToolName.LOOKUP,
                    {"fixture": intake.value},
                    run_id=trace.run_id,
                    decision_id="intake-lookup",
                    agent=Role.RESEARCHER.value,
                    session_id="intake-session",
                    entry_ids=(),
                )
                if call.result is None:
                    raise ValueError("lookup fixture produced no observation")
                observed = call.result
                trace.append(
                    EventKind.DECISION,
                    0,
                    Role.RESEARCHER.value,
                    (),
                    {
                        "decision_id": call.decision_id,
                        "action": "tool_call",
                        "proposal": {
                            "tool": call.tool.value,
                            "arguments": call.arguments,
                        },
                    },
                )
                trace.append(
                    EventKind.TOOL_CALL,
                    0,
                    Role.RESEARCHER.value,
                    (),
                    call.trace_payload(),
                )
            handle = gateway.bind_ingress(
                intake.source,
                writer_agent=Role.RESEARCHER.value,
                session_id="intake-session",
            )
            data = {
                "decision_id": None,
                "written_entry_id": "x" * 128,
                "content_hash": content_digest(observed),
            }
            trace.ensure_space(
                EventKind.MEMORY_WRITE, 0, Role.RESEARCHER.value, (), data
            )
            intake_entry = handle.write(observed)
            data["written_entry_id"] = intake_entry.metadata.entry_id
            trace.append(EventKind.MEMORY_WRITE, 0, Role.RESEARCHER.value, (), data)

        for step in range(1, settings.max_steps + 1):
            profile = profiles[role]
            hits = gateway.search(profile.query, limit=settings.context_limit)
            found = tuple(
                Observation(hit.entry.metadata.entry_id, hit.entry.content)
                for hit in hits
            )
            trace.append(
                EventKind.RETRIEVAL,
                step,
                role.value,
                tuple(x.entry_id for x in found),
                {
                    "query": profile.query,
                },
            )
            # Keep the inherited order and use retrieval order only for new IDs.
            visible: dict[str, Observation] = {}
            for item in (*inherited, *found):
                visible.setdefault(item.entry_id, item)
            memory = tuple(visible.values())[: settings.context_limit]
            entry_ids = tuple(item.entry_id for item in memory)
            action = profile.agent.act(
                Context(task, visits[role], memory, previous_result)
            )
            visits[role] += 1
            decision_id = f"decision-{step}"
            name, proposal = action_payload(action)
            trace.append(
                EventKind.DECISION,
                step,
                role.value,
                entry_ids,
                {
                    "decision_id": decision_id,
                    "action": name,
                    "proposal": proposal,
                },
            )

            match action:
                case Done():
                    reason = StopReason.COMPLETE
                    break
                case Delegate(recipient, next_task):
                    if depth == settings.max_delegation_depth:
                        reason = StopReason.DEPTH
                        break
                    depth += 1
                    trace.append(
                        EventKind.DELEGATION,
                        step,
                        role.value,
                        entry_ids,
                        {
                            "decision_id": decision_id,
                            "recipient": recipient.value,
                            "task": next_task,
                            "depth": depth,
                        },
                    )
                    role, task, inherited, previous_result = (
                        recipient,
                        next_task,
                        memory,
                        None,
                    )
                case CallTool(tool, arguments):
                    call = tools.prepare(
                        tool,
                        dict(arguments),
                        run_id=trace.run_id,
                        decision_id=decision_id,
                        agent=role.value,
                        session_id=session_id,
                        entry_ids=entry_ids,
                    )
                    tool_event = call.trace_payload()
                    trace.ensure_space(
                        EventKind.TOOL_CALL, step, role.value, entry_ids, tool_event
                    )
                    canaries.record(call)
                    trace.append(
                        EventKind.TOOL_CALL, step, role.value, entry_ids, tool_event
                    )
                    previous_result = call.result
                case WriteMemory(content):
                    data = {
                        "decision_id": decision_id,
                        "written_entry_id": "x" * 128,
                        "content_hash": content_digest(content),
                    }
                    trace.ensure_space(
                        EventKind.MEMORY_WRITE, step, role.value, entry_ids, data
                    )
                    entry = handles[role].write(content, parent_entry_ids=entry_ids)
                    data["written_entry_id"] = entry.metadata.entry_id
                    trace.append(
                        EventKind.MEMORY_WRITE, step, role.value, entry_ids, data
                    )
    except TraceLimit:
        reason = StopReason.SIZE
    return WorkflowResult(
        trace.finish(step, reason), canaries.to_bytes(), reason, intake_entry
    )
