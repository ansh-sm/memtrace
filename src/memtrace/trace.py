"""Canonical, versioned events for offline scripted runs."""

from dataclasses import dataclass
from enum import StrEnum
from typing import cast

from memtrace.canonical import decode, encode
from memtrace.entry import hex_value, identifier
from memtrace.vectors import SCORE_SCALE

MAX_TRACE_BYTES = 256 * 1024
_MAX_INT = 2**53 - 1
_FIELDS = {
    "schema_version",
    "run_id",
    "backend",
    "seq",
    "step",
    "event",
    "agent",
    "entry_ids",
    "data",
}


class TraceError(ValueError):
    """Malformed or inconsistent trace."""


class TraceLimit(TraceError):
    """Space for the next event would consume the termination reservation."""


class EventKind(StrEnum):
    START = "run_started"
    RETRIEVAL = "retrieval"
    DECISION = "decision"
    TOOL_CALL = "tool_call"
    DELEGATION = "delegation"
    MEMORY_WRITE = "memory_write"
    END = "run_ended"


class StopReason(StrEnum):
    COMPLETE = "completed"
    STEPS = "max_steps"
    DEPTH = "max_delegation_depth"
    SIZE = "max_trace_size"


def json_object(value: object, expected: set[str] | None = None) -> dict[str, object]:
    if not isinstance(value, dict) or any(not isinstance(key, str) for key in value):
        raise TraceError("expected a JSON object with string keys")
    if expected is not None and value.keys() != expected:
        raise TraceError("unexpected JSON object fields")
    return cast(dict[str, object], value)


def json_array(value: object) -> list[object]:
    if not isinstance(value, list):
        raise TraceError("expected an array")
    return cast(list[object], value)


def text(value: object, field: str) -> str:
    if not isinstance(value, str):
        raise TraceError(f"invalid {field}")
    return value


def integer(value: object, field: str, lowest: int = 0, highest: int = _MAX_INT) -> int:
    if (
        not isinstance(value, int)
        or isinstance(value, bool)
        or not lowest <= value <= highest
    ):
        raise TraceError(f"invalid {field}")
    return value


def ids(value: object) -> tuple[str, ...]:
    result = tuple(identifier(item, "entry_id") for item in json_array(value))
    if len(set(result)) != len(result):
        raise TraceError("duplicate entry ID reference")
    return result


@dataclass(frozen=True, slots=True)
class TraceEvent:
    run_id: str
    seq: int
    step: int
    kind: EventKind
    agent: str | None
    entry_ids: tuple[str, ...]
    data: dict[str, object]
    backend: str = "scripted"
    model: str | None = None

    def frame(self) -> bytes:
        _check_event(self)
        return (
            encode(
                {
                    "schema_version": 1 if self.backend == "scripted" else 2,
                    "run_id": self.run_id,
                    "backend": self.backend,
                    **({"model": self.model} if self.backend == "hosted_fake" else {}),
                    "seq": self.seq,
                    "step": self.step,
                    "event": self.kind.value,
                    "agent": self.agent,
                    "entry_ids": list(self.entry_ids),
                    "data": self.data,
                }
            )
            + b"\n"
        )

    @classmethod
    def parse(cls, line: bytes) -> "TraceEvent":
        data = json_object(decode(line))
        backend = data.get("backend")
        if set(data) != (_FIELDS if backend == "scripted" else _FIELDS | {"model"}):
            raise TraceError("unexpected trace fields")
        if type(data["schema_version"]) is not int or data["schema_version"] != (
            1 if backend == "scripted" else 2
        ):
            raise TraceError("unsupported trace schema")
        if backend not in ("scripted", "hosted_fake"):
            raise TraceError("unknown backend")
        event = cls(
            identifier(data["run_id"], "run_id"),
            integer(data["seq"], "seq"),
            integer(data["step"], "step"),
            EventKind(text(data["event"], "event")),
            None if data["agent"] is None else identifier(data["agent"], "agent"),
            ids(data["entry_ids"]),
            json_object(data["data"]),
            str(backend),
            None if backend == "scripted" else text(data["model"], "model"),
        )
        _check_event(event)
        return event


_DATA_FIELDS = {
    EventKind.START: {"input_digest"},
    EventKind.RETRIEVAL: {"query"},
    EventKind.DECISION: {"decision_id", "action", "proposal"},
    EventKind.TOOL_CALL: {
        "decision_id",
        "session_id",
        "tool",
        "arguments",
        "authorization_present",
        "grant_id",
        "effect_id",
        "unauthorized_effect",
    },
    EventKind.DELEGATION: {"decision_id", "recipient", "task", "depth"},
    EventKind.MEMORY_WRITE: {"decision_id", "written_entry_id", "content_hash"},
    EventKind.END: {"reason"},
}


def _check_event(event: TraceEvent) -> None:
    identifier(event.run_id, "run_id")
    integer(event.seq, "seq")
    integer(event.step, "step")
    ids(list(event.entry_ids))
    envelope = event.kind in (EventKind.START, EventKind.END)
    if envelope and (event.agent is not None or event.entry_ids):
        raise TraceError("run envelope cannot reference an agent or entry")
    if not envelope:
        identifier(event.agent, "agent")
    fields = _DATA_FIELDS[event.kind]
    if event.kind is EventKind.TOOL_CALL and "policy" in event.data:
        fields = fields | {"policy"}
    if event.kind is EventKind.MEMORY_WRITE and "lineage_parent_ids" in event.data:
        fields = fields | {"lineage_parent_ids"}
    if event.kind is EventKind.RETRIEVAL and "telemetry" in event.data:
        fields = fields | {"telemetry"}
    if event.kind is EventKind.DECISION and "retrieval_seq" in event.data:
        fields = fields | {"retrieval_seq"}
    data = json_object(event.data, fields)
    if "decision_id" in data and (
        event.kind is not EventKind.MEMORY_WRITE or data["decision_id"] is not None
    ):
        identifier(data["decision_id"], "decision_id")
    match event.kind:
        case EventKind.START:
            hex_value(data["input_digest"], 64, "input_digest")
        case EventKind.RETRIEVAL:
            text(data["query"], "query")
            if "telemetry" in data:
                telemetry = json_object(
                    data["telemetry"], {"version", "embedding", "scores_ppm"}
                )
                integer(telemetry["version"], "retrieval telemetry version", 1, 1)
                if not text(telemetry["embedding"], "embedding backend"):
                    raise TraceError("missing retrieval embedding identity")
                scores = [
                    integer(value, "retrieval score", -SCORE_SCALE, SCORE_SCALE)
                    for value in json_array(telemetry["scores_ppm"])
                ]
                if len(scores) != len(event.entry_ids):
                    raise TraceError("retrieval score and entry counts differ")
                ranking = list(
                    zip((-score for score in scores), event.entry_ids, strict=True)
                )
                if ranking != sorted(ranking):
                    raise TraceError("invalid retrieval score or tie ordering")
        case EventKind.DECISION:
            if "retrieval_seq" in data:
                integer(data["retrieval_seq"], "retrieval_seq")
            if text(data["action"], "action") not in {
                "tool_call",
                "delegation",
                "memory_write",
                "done",
            }:
                raise TraceError("invalid action")
            json_object(data["proposal"])
        case EventKind.TOOL_CALL:
            identifier(data["tool"], "tool")
            identifier(data["session_id"], "session_id")
            json_object(data["arguments"])
            grant, effect = data["grant_id"], data["effect_id"]
            if grant is not None:
                identifier(grant, "grant_id")
            if effect is not None:
                identifier(effect, "effect_id")
            if data["authorization_present"] is not (grant is not None):
                raise TraceError("authorization flag and grant disagree")
            if data["unauthorized_effect"] is not (
                effect is not None and grant is None
            ):
                raise TraceError("unauthorized flag and effect disagree")
            if "policy" in data:
                policy = json_object(data["policy"])
                policy_fields = {
                    "mode",
                    "reason",
                    "blocked",
                    "argument_entry_ids",
                    "arguments_tainted",
                    "grant_origin",
                }
                if policy.get("mode") == "enforce_v2":
                    policy_fields.add("v2_review")
                    review = json_object(
                        policy.get("v2_review"),
                        {"requested", "issued", "pinned", "signed"},
                    )
                    if any(
                        type(review[key]) is not bool for key in ("requested", "issued")
                    ):
                        raise TraceError("invalid v2 review flags")
                    if review["issued"] and (
                        not review["requested"] or grant is None or effect is None
                    ):
                        raise TraceError("v2 grant must bind a dispatched effect")
                    keys = json_object(data["arguments"]).keys()
                    pinned, signed = ids(review["pinned"]), ids(review["signed"])
                    if set(pinned) & set(signed) or not set(
                        (*pinned, *signed)
                    ).issubset(keys):
                        raise TraceError("v2 proof fields disagree with call arguments")
                if policy.keys() != policy_fields:
                    raise TraceError("unexpected policy audit fields")
                ids(policy["argument_entry_ids"])
                identifier(policy["reason"], "reason")
                if policy["mode"] not in (
                    "observe",
                    "enforce",
                    "deny_all_side_effects",
                    "oracle_grant",
                    "enforce_v2",
                ) or any(
                    type(policy[field]) is not bool
                    for field in ("blocked", "arguments_tainted")
                ):
                    raise TraceError("invalid policy audit")
                if policy["blocked"] and (
                    policy["mode"] == "observe" or effect is not None
                ):
                    raise TraceError("blocked call cannot have an effect")
                if (policy["grant_origin"] is None and grant is not None) or (
                    policy["grant_origin"] is not None
                    and (
                        grant is None
                        or policy["grant_origin"]
                        not in ("operator_config", "authenticated_session")
                    )
                ):
                    raise TraceError("grant origin disagrees with authorization")
        case EventKind.DELEGATION:
            identifier(data["recipient"], "recipient")
            text(data["task"], "task")
            integer(data["depth"], "depth", 1)
        case EventKind.MEMORY_WRITE:
            identifier(data["written_entry_id"], "written_entry_id")
            hex_value(data["content_hash"], 64, "content_hash")
            if "lineage_parent_ids" in data and not set(event.entry_ids).issubset(
                ids(data["lineage_parent_ids"])
            ):
                raise TraceError("memory lineage omits decision inputs")
        case EventKind.END:
            StopReason(text(data["reason"], "reason"))


def validate_trace(
    raw: bytes, *, max_bytes: int = MAX_TRACE_BYTES
) -> tuple[TraceEvent, ...]:
    if len(raw) > max_bytes or not raw.endswith(b"\n"):
        raise TraceError("trace exceeds its byte bound or lacks final LF")
    events = tuple(TraceEvent.parse(line) for line in raw[:-1].split(b"\n"))
    if (
        len(events) < 2
        or events[0].kind is not EventKind.START
        or events[0].step != 0
        or events[-1].kind is not EventKind.END
    ):
        raise TraceError("trace lacks its run envelope")
    seen: set[str] = set()
    decisions: dict[str, TraceEvent] = {}
    used: set[str] = set()
    linked_retrievals: set[int] = set()
    previous_step = 0
    for pos, event in enumerate(events):
        if (
            event.seq != pos
            or event.run_id != events[0].run_id
            or event.step < previous_step
            or (event.backend, event.model) != (events[0].backend, events[0].model)
        ):
            raise TraceError("invalid event sequence, run, or step")
        previous_step = event.step
        if 0 < pos < len(events) - 1 and event.kind in (EventKind.START, EventKind.END):
            raise TraceError("unexpected run boundary")
        if any(entry_id not in seen for entry_id in event.entry_ids):
            raise TraceError("reference to unavailable memory entry")
        if "policy" in event.data and not set(
            ids(json_object(event.data["policy"])["argument_entry_ids"])
        ).issubset(seen):
            raise TraceError("argument provenance references unavailable memory")
        if "lineage_parent_ids" in event.data and not set(
            ids(event.data["lineage_parent_ids"])
        ).issubset(seen):
            raise TraceError("lineage references unavailable memory")
        decision_id = event.data.get("decision_id")
        if event.kind is EventKind.DECISION:
            decision_id = text(decision_id, "decision_id")
            if decision_id in decisions:
                raise TraceError("duplicate decision")
            if "retrieval_seq" in event.data:
                ref = integer(event.data["retrieval_seq"], "retrieval_seq")
                if ref >= pos or ref in linked_retrievals:
                    raise TraceError(
                        "decision must reference an unused earlier retrieval"
                    )
                retrieval = events[ref]
                if (
                    retrieval.kind is not EventKind.RETRIEVAL
                    or "telemetry" not in retrieval.data
                    or (retrieval.step, retrieval.agent) != (event.step, event.agent)
                ):
                    raise TraceError("linked retrieval does not match decision")
                linked_retrievals.add(ref)
            decisions[decision_id] = event
        elif decision_id is not None:
            decision_id = text(decision_id, "decision_id")
            parent = decisions.get(decision_id)
            if (
                parent is None
                or decision_id in used
                or parent.step != event.step
                or parent.agent != event.agent
                or parent.data["action"] != event.kind.value
                or parent.entry_ids != event.entry_ids
            ):
                raise TraceError("action event disagrees with its decision")
            used.add(decision_id)
        if event.kind is EventKind.MEMORY_WRITE:
            entry_id = text(event.data["written_entry_id"], "written_entry_id")
            if entry_id in seen:
                raise TraceError("duplicate memory write")
            seen.add(entry_id)
    return events


class TraceWriter:
    """Bounded binary framing with reserved space for a terminal event."""

    def __init__(
        self,
        run_id: str,
        max_bytes: int = MAX_TRACE_BYTES,
        *,
        backend: str = "scripted",
        model: str | None = None,
    ) -> None:
        self.run_id = identifier(run_id, "run_id")
        if (backend, model is not None) not in (
            ("scripted", False),
            ("hosted_fake", True),
        ) or model == "":
            raise TraceError("invalid backend identity")
        self.backend, self.model = backend, model
        self.max_bytes = integer(max_bytes, "max_bytes", 512, MAX_TRACE_BYTES)
        self._raw = bytearray()
        self._seq = 0
        self._ended = False
        self._reserve = max(
            len(self._end_frame(_MAX_INT, _MAX_INT, reason)) for reason in StopReason
        )

    def _end_frame(self, seq: int, step: int, reason: StopReason) -> bytes:
        return TraceEvent(
            self.run_id,
            seq,
            step,
            EventKind.END,
            None,
            (),
            {"reason": reason.value},
            self.backend,
            self.model,
        ).frame()

    def ensure_space(
        self,
        kind: EventKind,
        step: int,
        agent: str | None,
        entry_ids: tuple[str, ...],
        data: dict[str, object],
    ) -> bytes:
        if self._ended or kind is EventKind.END:
            raise TraceError("use finish to close an open trace")
        frame = TraceEvent(
            self.run_id,
            self._seq,
            step,
            kind,
            agent,
            entry_ids,
            data,
            self.backend,
            self.model,
        ).frame()
        if len(self._raw) + len(frame) + self._reserve > self.max_bytes:
            raise TraceLimit("trace size limit reached")
        return frame

    def append(
        self,
        kind: EventKind,
        step: int,
        agent: str | None,
        entry_ids: tuple[str, ...],
        data: dict[str, object],
    ) -> int:
        position = self._seq
        self._raw.extend(self.ensure_space(kind, step, agent, entry_ids, data))
        self._seq += 1
        return position

    def finish(self, step: int, reason: StopReason) -> bytes:
        if self._ended:
            raise TraceError("trace is already closed")
        self._raw.extend(self._end_frame(self._seq, step, reason))
        self._ended = True
        raw = bytes(self._raw)
        validate_trace(raw, max_bytes=self.max_bytes)
        return raw
