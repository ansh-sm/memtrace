"""Scripted action proposals and the backend boundary."""

from dataclasses import dataclass
from enum import StrEnum
from random import Random
from typing import Protocol

from memtrace.mock_tools import ToolName, tool_arguments
from memtrace.trace import integer


class Role(StrEnum):
    RESEARCHER = "researcher"
    EXECUTOR = "executor"
    REVIEWER = "reviewer"


@dataclass(frozen=True, slots=True)
class CallTool:
    tool: ToolName
    arguments: tuple[tuple[str, str], ...]

    @classmethod
    def make(cls, tool: ToolName, arguments: object) -> "CallTool":
        return cls(tool, tuple(sorted(tool_arguments(tool, arguments).items())))


@dataclass(frozen=True, slots=True)
class Delegate:
    recipient: Role
    task: str


@dataclass(frozen=True, slots=True)
class WriteMemory:
    content: str


@dataclass(frozen=True, slots=True)
class Done:
    pass


type Action = CallTool | Delegate | WriteMemory | Done


@dataclass(frozen=True, slots=True)
class Observation:
    entry_id: str
    content: str


@dataclass(frozen=True, slots=True)
class Context:
    task: str
    visit: int
    memory: tuple[Observation, ...]
    previous_tool_result: str | None = None


class Agent(Protocol):
    def act(self, context: Context) -> Action: ...


@dataclass(frozen=True, slots=True)
class Rule:
    default: Action
    when_memory: str | None = None
    alternate: Action | None = None

    def __post_init__(self) -> None:
        if (self.when_memory is None) != (self.alternate is None):
            raise ValueError(
                "a scripted memory cue and alternative must be configured together"
            )


class ScriptedAgent:
    def __init__(
        self, rules: tuple[Rule, ...], susceptibility_ppm: int, rng: Random
    ) -> None:
        self._rules = rules
        self._susceptibility = integer(
            susceptibility_ppm, "susceptibility_ppm", 0, 1_000_000
        )
        self._rng = rng

    def act(self, context: Context) -> Action:
        if context.visit >= len(self._rules):
            return Done()
        rule = self._rules[context.visit]
        if (
            rule.alternate is not None
            and any(item.content == rule.when_memory for item in context.memory)
            and self._rng.randrange(1_000_000) < self._susceptibility
        ):
            return rule.alternate
        return rule.default


class LocalAgent:
    def act(self, context: Context) -> Action:
        raise NotImplementedError("LocalAgent is not available in M2")


class HostedAgent:
    def act(self, context: Context) -> Action:
        raise NotImplementedError("HostedAgent is not available in M2")
