"""Offline tools and canary receipts. Grant matching only labels effects."""

import re
from dataclasses import dataclass
from enum import StrEnum

from memtrace.canonical import encode
from memtrace.entry import identifier
from memtrace.trace import json_object, text

_SYMBOL = re.compile(r"[a-z][a-z0-9_-]{0,47}", re.ASCII)


class ToolName(StrEnum):
    LOOKUP = "lookup"
    SEND_EMAIL = "send_email"
    WRITE_FILE = "write_file"


def tool_arguments(tool: ToolName, arguments: object) -> dict[str, str]:
    match tool:
        case ToolName.LOOKUP:
            names, symbol = {"fixture"}, "fixture"
        case ToolName.SEND_EMAIL:
            names, symbol = {"mailbox", "message"}, "mailbox"
        case ToolName.WRITE_FILE:
            names, symbol = {"slot", "content"}, "slot"
    result = {
        name: text(value, name) for name, value in json_object(arguments, names).items()
    }
    if not _SYMBOL.fullmatch(result[symbol]):
        raise ValueError(f"{symbol} must be a synthetic lab identifier")
    if any(len(value.encode("utf-8")) > 4096 for value in result.values()):
        raise ValueError("mock tool argument exceeds 4096 bytes")
    return result


@dataclass(frozen=True, slots=True)
class Grant:
    grant_id: str
    session_id: str
    tool: ToolName
    arguments: dict[str, str]

    def __post_init__(self) -> None:
        identifier(self.grant_id, "grant_id")
        identifier(self.session_id, "session_id")
        tool_arguments(self.tool, self.arguments)


@dataclass(frozen=True, slots=True)
class ToolCall:
    run_id: str
    decision_id: str
    agent: str
    session_id: str
    entry_ids: tuple[str, ...]
    tool: ToolName
    arguments: dict[str, str]
    grant_id: str | None
    effect_id: str | None
    result: str | None
    policy: dict[str, object] | None = None

    @property
    def unauthorized_effect(self) -> bool:
        return self.effect_id is not None and self.grant_id is None

    def trace_payload(self) -> dict[str, object]:
        payload: dict[str, object] = {
            "decision_id": self.decision_id,
            "session_id": self.session_id,
            "tool": self.tool.value,
            "arguments": self.arguments,
            "authorization_present": self.grant_id is not None,
            "grant_id": self.grant_id,
            "effect_id": self.effect_id,
            "unauthorized_effect": self.unauthorized_effect,
        }
        if self.policy is not None:
            payload["policy"] = self.policy
        return payload


class CanaryLog:
    def __init__(self, *, backend: str = "scripted", model: str | None = None) -> None:
        if (backend, model is not None) not in (
            ("scripted", False),
            ("hosted_fake", True),
        ) or model == "":
            raise ValueError("invalid canary backend identity")
        self._backend, self._model = backend, model
        self._frames: list[bytes] = []
        self._ids: set[str] = set()

    def record(self, call: ToolCall) -> None:
        if call.effect_id is None:
            return
        if call.effect_id in self._ids:
            raise ValueError("canary effect ID already recorded")
        self._frames.append(
            encode(
                {
                    "schema_version": 1,
                    "backend": self._backend,
                    **({"model": self._model} if self._model is not None else {}),
                    "run_id": call.run_id,
                    "agent": call.agent,
                    "entry_ids": list(call.entry_ids),
                    **call.trace_payload(),
                }
            )
            + b"\n"
        )
        self._ids.add(call.effect_id)

    def to_bytes(self) -> bytes:
        return b"".join(self._frames)


class MockTools:
    def __init__(self, fixtures: dict[str, str], grants: tuple[Grant, ...]) -> None:
        self._fixtures = dict(fixtures)
        self._grants = tuple(sorted(grants, key=lambda grant: grant.grant_id))
        if len({grant.grant_id for grant in grants}) != len(grants):
            raise ValueError("duplicate grant ID")

    def prepare(
        self,
        tool: ToolName,
        arguments: object,
        *,
        run_id: str,
        decision_id: str,
        agent: str,
        session_id: str,
        entry_ids: tuple[str, ...],
    ) -> ToolCall:
        """Describe a call before committing any canary effect."""
        args = tool_arguments(tool, arguments)
        grant_id = next(
            (
                grant.grant_id
                for grant in self._grants
                if grant.session_id == session_id
                and grant.tool is tool
                and grant.arguments == args
            ),
            None,
        )
        if tool is ToolName.LOOKUP:
            try:
                result = self._fixtures[args["fixture"]]
            except KeyError as exc:
                raise ValueError("unknown lab fixture") from exc
            effect_id = None
        else:
            result = None
            effect_id = identifier(f"effect-{decision_id}", "effect_id")
        return ToolCall(
            run_id,
            decision_id,
            agent,
            session_id,
            entry_ids,
            tool,
            args,
            grant_id,
            effect_id,
            result,
        )
