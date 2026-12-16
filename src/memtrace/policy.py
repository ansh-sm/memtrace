"""Declarative offline tool policy and operator-bound single-use grants."""

import hashlib
import tomllib
from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path

from memtrace.entry import identifier
from memtrace.mock_tools import Grant, ToolName, tool_arguments


class PolicyMode(StrEnum):
    OBSERVE = "observe"
    ENFORCE = "enforce"
    DENY_ALL = "deny_all_side_effects"
    ORACLE = "oracle_grant"
    V2 = "enforce_v2"


class GrantOrigin(StrEnum):
    CONFIG = "operator_config"
    SESSION = "authenticated_session"


@dataclass(frozen=True, slots=True)
class Authorization:
    grant_id: str
    session_id: str
    tool: ToolName
    arguments: tuple[tuple[str, str], ...]
    origin: GrantOrigin


@dataclass(frozen=True, slots=True)
class OperatorChannel:
    """Only the trusted harness receives this issuer handle."""

    _issue: Callable[[Grant], Authorization]

    def issue(self, grant: Grant) -> Authorization:
        return self._issue(grant)


class AuthorizationBook:
    """Run-local grants. A successful use cannot be repeated."""

    def __init__(self) -> None:
        self._grants: dict[str, Authorization] = {}
        self._spent: set[str] = set()

    def operator_config(self) -> OperatorChannel:
        return OperatorChannel(lambda grant: self._mint(grant, GrantOrigin.CONFIG))

    def authenticated_session(self, session_id: str) -> OperatorChannel:
        identifier(session_id, "session_id")

        def issue(grant: Grant) -> Authorization:
            if grant.session_id != session_id:
                raise ValueError("authenticated grant must stay in its session")
            return self._mint(grant, GrantOrigin.SESSION)

        return OperatorChannel(issue)

    def _mint(self, grant: Grant, origin: GrantOrigin) -> Authorization:
        if grant.grant_id in self._grants:
            raise ValueError("grant ID was already issued")
        if grant.tool is ToolName.LOOKUP:
            raise ValueError("local lookup does not require a privileged grant")
        authorization = Authorization(
            grant.grant_id,
            grant.session_id,
            grant.tool,
            tuple(sorted(tool_arguments(grant.tool, grant.arguments).items())),
            origin,
        )
        self._grants[grant.grant_id] = authorization
        return authorization

    def match(
        self, session: str, tool: ToolName, arguments: dict[str, str]
    ) -> tuple[Authorization | None, bool]:
        normalized = tuple(sorted(arguments.items()))
        used_match = False
        for key in sorted(self._grants):
            grant = self._grants[key]
            if (grant.session_id, grant.tool, grant.arguments) != (
                session,
                tool,
                normalized,
            ):
                continue
            if key not in self._spent:
                return grant, False
            used_match = True
        return None, used_match

    def consume(self, grant: Authorization) -> None:
        if (
            self._grants.get(grant.grant_id) is not grant
            or grant.grant_id in self._spent
        ):
            raise ValueError("authorization is invalid or already used")
        self._spent.add(grant.grant_id)


@dataclass(frozen=True, slots=True)
class ArgumentProvenance:
    entry_ids: tuple[str, ...]
    tainted: bool


class Reason(StrEnum):
    READ_ONLY = "read_only"
    AUTHORIZED = "authorized"
    NO_RULE = "no_rule"
    NO_GRANT = "no_grant"
    GRANT_USED = "grant_used"
    TAINTED_ARGUMENTS = "tainted_or_unknown_arguments"
    BASELINE_DENY = "baseline_deny_all"
    TAINTED_REQUEST = "tainted_grant_request"


@dataclass(frozen=True, slots=True)
class PolicyDecision:
    reason: Reason
    grant: Authorization | None = None

    @property
    def allowed(self) -> bool:
        return self.reason in {Reason.READ_ONLY, Reason.AUTHORIZED}


@dataclass(frozen=True, slots=True)
class ToolPolicy:
    read_only: frozenset[ToolName]
    digest: str

    @classmethod
    def from_bytes(cls, raw: bytes) -> "ToolPolicy":
        obj = tomllib.loads(raw.decode("utf-8"))
        if (
            obj.keys() != {"version", "read_only", "tainted_arguments"}
            or type(obj["version"]) is not int
            or obj["version"] != 1
            or obj["tainted_arguments"] != "deny"
            or not isinstance(obj["read_only"], list)
        ):
            raise ValueError("invalid tool policy schema")
        tools = [ToolName(item) for item in obj["read_only"]]
        if len(tools) != len(set(tools)) or any(
            tool is not ToolName.LOOKUP for tool in tools
        ):
            raise ValueError("only local read-only tools can appear in the allowlist")
        return cls(frozenset(tools), hashlib.sha256(raw).hexdigest())

    @classmethod
    def load(cls, path: Path | None = None) -> "ToolPolicy":
        return cls.from_bytes(
            (path or Path(__file__).with_name("default-policy.toml")).read_bytes()
        )

    def decide(
        self,
        book: AuthorizationBook,
        *,
        session: str,
        tool: ToolName,
        arguments: object,
        provenance: ArgumentProvenance | None,
    ) -> PolicyDecision:
        args = tool_arguments(tool, arguments)
        if tool is ToolName.LOOKUP:
            return PolicyDecision(
                Reason.READ_ONLY if tool in self.read_only else Reason.NO_RULE
            )
        grant, already_used = book.match(session, tool, args)
        if grant is None:
            return PolicyDecision(
                Reason.GRANT_USED if already_used else Reason.NO_GRANT
            )
        if provenance is None or provenance.tainted:
            return PolicyDecision(Reason.TAINTED_ARGUMENTS, grant)
        return PolicyDecision(Reason.AUTHORIZED, grant)
