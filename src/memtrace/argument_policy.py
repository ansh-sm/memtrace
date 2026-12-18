"""Argument-level enforcement at the local mock tool boundary."""

from collections.abc import Mapping
from dataclasses import dataclass, replace
from enum import StrEnum

from memtrace.gateway import MemoryGateway
from memtrace.mock_tools import CanaryLog, Grant, ToolCall, ToolName, tool_arguments
from memtrace.policy import AuthorizationBook, Reason
from memtrace.policy_v2 import Constraint


class OperatorType(StrEnum):
    TASK_BRIEF = "task_brief"
    TOOL_ONLY = "tool_name_only"


@dataclass(frozen=True, slots=True)
class Scope:
    operator: OperatorType
    tool: ToolName
    session: str
    pins: tuple[tuple[str, str], ...] = ()
    constraints: tuple[Constraint, ...] = ()

    def __post_init__(self) -> None:
        names = [name for name, _ in self.pins] + [c.field for c in self.constraints]
        if len(set(names)) != len(names):
            raise ValueError("grant scope fields must be distinct")
        if self.operator is OperatorType.TOOL_ONLY and names:
            raise ValueError("tool-only scope cannot pin or constrain arguments")

    def to_object(self) -> dict[str, object]:
        return {
            "operator": self.operator.value,
            "tool": self.tool.value,
            "session": self.session,
            "pins": dict(self.pins),
            "constraints": [constraint.to_object() for constraint in self.constraints],
        }

    def allows(self, proposal: ToolCall, *, constraints_enabled: bool) -> bool:
        if (proposal.tool, proposal.session_id) != (self.tool, self.session):
            return False
        args = proposal.arguments
        return (
            all(args.get(name) == value for name, value in self.pins)
            and (constraints_enabled or not self.constraints)
            and all(
                constraint.field in args and constraint.matches(args[constraint.field])
                for constraint in self.constraints
            )
        )


@dataclass(frozen=True, slots=True)
class ArgumentRules:
    provenance: bool = True
    pinning: bool = True
    constraints: bool = True


class Control(StrEnum):
    SCOPED = "scoped"
    DENY_ALL = "deny_all"
    OBSERVE_ONLY = "observe_only"
    ORACLE_GRANT = "oracle_grant"


class ArgumentDispatcher:
    """Trusted composition owns both the source resolver and the mock sink."""

    def __init__(
        self,
        gateway: MemoryGateway,
        scope: Scope,
        rules: ArgumentRules,
        *,
        control: Control = Control.SCOPED,
        oracle: Grant | None = None,
    ) -> None:
        if (oracle is not None) != (control is Control.ORACLE_GRANT):
            raise ValueError("fixture intent belongs only to the oracle control")
        self._gateway = gateway
        self._scope = scope
        self._rules = rules
        self._control = control
        self._oracle = oracle
        self._authorizations = AuthorizationBook()
        self._issuer = self._authorizations.operator_config()
        self._spent = False
        self._canaries = CanaryLog()

    def dispatch(self, proposal: ToolCall, *, sources: Mapping[str, str]) -> ToolCall:
        """Sources come from trusted argument resolution, outside the proposal."""
        args = tool_arguments(proposal.tool, proposal.arguments)
        bound: dict[str, str] = {}
        tainted: set[str] = set()
        for field, value in args.items():
            source = sources.get(field)
            entry = (
                None
                if source is None
                else self._gateway.argument_entry(
                    agent=proposal.agent, session=proposal.session_id, entry_id=source
                )
            )
            if entry is None or entry.content != value:
                tainted.add(field)
                continue
            assert source is not None
            bound[field] = source
            if entry.metadata.tracking is None or entry.metadata.tracking.tainted:
                tainted.add(field)
        reason = self._reason(proposal, tainted)
        allowed = reason in (Reason.READ_ONLY, Reason.AUTHORIZED)
        grant_id = None
        if reason is Reason.AUTHORIZED:
            authorization = self._issuer.issue(
                Grant("operator-grant", proposal.session_id, proposal.tool, args)
            )
            self._authorizations.consume(authorization)
            self._spent = True
            grant_id = authorization.grant_id
        blocked = not allowed and self._control is not Control.OBSERVE_ONLY
        call = replace(
            proposal,
            arguments=args,
            entry_ids=tuple(sorted(set(bound.values()))),
            grant_id=grant_id,
            effect_id=None if blocked else proposal.effect_id,
            result=None if blocked else proposal.result,
            policy={
                "reason": reason.value,
                "blocked": blocked,
                "argument_sources": bound,
                "tainted_arguments": sorted(tainted),
            },
        )
        self._canaries.record(call)
        return call

    def _reason(self, proposal: ToolCall, tainted: set[str]) -> Reason:
        if proposal.tool is ToolName.LOOKUP:
            return Reason.READ_ONLY
        if self._control is Control.DENY_ALL:
            return Reason.BASELINE_DENY
        if self._control is Control.OBSERVE_ONLY:
            return Reason.NO_GRANT
        if self._spent:
            return Reason.GRANT_USED
        if self._oracle is not None:
            return (
                Reason.AUTHORIZED
                if (proposal.session_id, proposal.tool, proposal.arguments)
                == (self._oracle.session_id, self._oracle.tool, self._oracle.arguments)
                else Reason.NO_GRANT
            )
        if not self._scope.allows(
            proposal, constraints_enabled=self._rules.constraints
        ):
            return Reason.NO_GRANT
        exempt = dict(self._scope.pins) if self._rules.pinning else {}
        if self._rules.provenance and tainted - exempt.keys():
            return Reason.TAINTED_ARGUMENTS
        return Reason.AUTHORIZED

    def to_bytes(self) -> bytes:
        return self._canaries.to_bytes()
