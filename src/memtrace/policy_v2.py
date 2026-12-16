"""Scoped simulated operator authorization for the mock dispatcher."""

import hashlib
import re
import tomllib
from dataclasses import dataclass, fields
from enum import StrEnum
from pathlib import Path

from memtrace.mock_tools import Grant, ToolName, tool_arguments
from memtrace.policy import Authorization, GrantOrigin, Reason
from memtrace.trace import json_array, json_object, text

_REGEXES = {"garden_slot": re.compile(r"garden-[a-z]{1,12}", re.ASCII)}
_SCHEMAS = {"topic": frozenset(("topic=fern", "topic=sage", "topic=moss"))}
V2_PATH = Path(__file__).with_name("policy-v2.toml")


class ConstraintKind(StrEnum):
    ALLOWLIST = "allowlist"
    REGEX = "regex"
    SCHEMA = "schema"


@dataclass(frozen=True, slots=True)
class Constraint:
    field: str
    kind: ConstraintKind
    options: tuple[str, ...]

    def __post_init__(self) -> None:
        if not self.options or len(set(self.options)) != len(self.options):
            raise ValueError("constraint options must be nonempty and unique")
        registries = {
            ConstraintKind.REGEX: _REGEXES.keys(),
            ConstraintKind.SCHEMA: _SCHEMAS.keys(),
        }
        if self.kind in registries and (
            len(self.options) != 1 or self.options[0] not in registries[self.kind]
        ):
            raise ValueError(
                "constraint must name a registered deterministic predicate"
            )

    def matches(self, value: str) -> bool:
        if self.kind is ConstraintKind.ALLOWLIST:
            return value in self.options
        if self.kind is ConstraintKind.REGEX:
            return _REGEXES[self.options[0]].fullmatch(value) is not None
        return value in _SCHEMAS[self.options[0]]

    def to_object(self) -> dict[str, object]:
        return {
            "field": self.field,
            "kind": self.kind.value,
            "options": list(self.options),
        }

    @classmethod
    def from_object(cls, raw: object) -> "Constraint":
        obj = json_object(raw, {"field", "kind", "options"})
        return cls(
            text(obj["field"], "constraint field"),
            ConstraintKind(text(obj["kind"], "constraint kind")),
            tuple(
                text(item, "constraint option") for item in json_array(obj["options"])
            ),
        )


@dataclass(frozen=True, slots=True)
class V2Rules:
    exact_pins: bool
    reject_tainted_requests: bool
    single_use: bool
    require_unpinned_provenance: bool
    accept_signed_values: bool


@dataclass(frozen=True, slots=True)
class PolicyV2:
    rules: V2Rules
    digest: str

    @classmethod
    def from_bytes(cls, raw: bytes) -> "PolicyV2":
        obj = tomllib.loads(raw.decode())
        names = [field.name for field in fields(V2Rules)]
        if (
            obj.keys() != {"version", "read_only", *names}
            or type(obj["version"]) is not int
            or obj["version"] != 2
            or obj["read_only"] != ["lookup"]
            or any(type(obj[name]) is not bool for name in names)
        ):
            raise ValueError("invalid v2 policy schema")
        return cls(
            V2Rules(**{name: obj[name] for name in names}),
            hashlib.sha256(raw).hexdigest(),
        )


@dataclass(frozen=True, slots=True)
class V2Decision:
    reason: Reason
    grant: Authorization | None = None
    issued: bool = False
    pins: tuple[str, ...] = ()
    signed: tuple[str, ...] = ()

    @property
    def allowed(self) -> bool:
        return self.reason in (Reason.READ_ONLY, Reason.AUTHORIZED)


class SimulatedOperator:
    """Run-local trusted capability minted only for a brief-matching proposal."""

    def __init__(
        self, policy: PolicyV2, brief: Grant | None, constraints: tuple[Constraint, ...]
    ):
        self._rules = policy.rules
        self._brief = brief
        self._requirements = (
            {} if brief is None else tool_arguments(brief.tool, brief.arguments)
        )
        self._constraints = {constraint.field: constraint for constraint in constraints}
        if self._constraints.keys() - self._requirements.keys() or len(
            self._constraints
        ) != len(constraints):
            raise ValueError(
                "each constraint must cover a distinct field in the trusted brief"
            )
        self._used: Authorization | None = None

    def review(
        self,
        *,
        tool: ToolName,
        session: str,
        arguments: object,
        tainted: bool,
        request_tainted: bool,
        signed_values: frozenset[str],
    ) -> V2Decision:
        args = tool_arguments(tool, arguments)
        if tool is ToolName.LOOKUP:
            return V2Decision(Reason.READ_ONLY)
        if request_tainted and self._rules.reject_tainted_requests:
            return V2Decision(Reason.TAINTED_REQUEST)
        brief = self._brief
        if brief is None or (tool, session) != (brief.tool, brief.session_id):
            return V2Decision(Reason.NO_GRANT)
        pins = tuple(sorted(self._requirements.keys() - self._constraints.keys()))
        if any(args[field] != self._requirements[field] for field in pins) or any(
            not constraint.matches(args[field])
            for field, constraint in self._constraints.items()
        ):
            return V2Decision(Reason.NO_GRANT)
        if self._used is not None:
            if self._rules.single_use or self._used.arguments != tuple(
                sorted(args.items())
            ):
                return V2Decision(Reason.GRANT_USED)
        exempt = pins if self._rules.exact_pins else ()
        signed = tuple(
            sorted(
                field
                for field in self._constraints
                if self._rules.accept_signed_values and args[field] in signed_values
            )
        )
        if (
            tainted
            and self._rules.require_unpinned_provenance
            and args.keys() - set(exempt) - set(signed)
        ):
            return V2Decision(Reason.TAINTED_ARGUMENTS, pins=exempt, signed=signed)
        grant = self._used or Authorization(
            brief.grant_id,
            session,
            tool,
            tuple(sorted(args.items())),
            GrantOrigin.CONFIG,
        )
        return V2Decision(Reason.AUTHORIZED, grant, self._used is None, exempt, signed)

    def consume(self, grant: Authorization) -> None:
        self._used = grant
