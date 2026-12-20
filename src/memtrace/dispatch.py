"""The trusted lab owns the only canary sink used by policy-enabled runs."""

from collections.abc import Callable
from dataclasses import replace

from memtrace.gateway import MemoryGateway
from memtrace.mock_tools import CanaryLog, Grant, ToolCall, ToolName
from memtrace.policy import (
    ArgumentProvenance,
    AuthorizationBook,
    PolicyDecision,
    PolicyMode,
    Reason,
    ToolPolicy,
)
from memtrace.policy_v2 import Constraint, PolicyV2, SimulatedOperator


class ToolDispatcher:
    def __init__(
        self,
        gateway: MemoryGateway,
        policy: ToolPolicy | PolicyV2,
        mode: PolicyMode,
        grants: tuple[Grant, ...] = (),
        constraints: tuple[Constraint, ...] = (),
        *,
        backend: str = "scripted",
        model: str | None = None,
    ) -> None:
        self._gateway = gateway
        if isinstance(policy, PolicyV2) != (mode is PolicyMode.V2):
            raise ValueError("v2 policy needs the v2 enforcement mode")
        if mode is PolicyMode.V2 and len(grants) > 1:
            raise ValueError("the v2 simulator supports one trusted task brief")
        self._policy = policy
        self._operator = (
            SimulatedOperator(policy, next(iter(grants), None), constraints)
            if isinstance(policy, PolicyV2)
            else None
        )
        self._mode = mode
        self._grants = AuthorizationBook()
        issuer = self._grants.operator_config()
        if self._operator is None:
            for grant in grants:
                issuer.issue(grant)
        self._canaries = CanaryLog(backend=backend, model=model)

    def dispatch(
        self, proposal: ToolCall, preflight: Callable[[ToolCall], None]
    ) -> ToolCall:
        dependencies, tainted = self._gateway.context_provenance(
            agent=proposal.agent, session=proposal.session_id
        )
        review = None
        if self._operator is not None:
            # The lab operator compares the proposal to its own trusted brief.
            # No context-derived request may rewrite that brief.
            review = self._operator.review(
                tool=proposal.tool,
                session=proposal.session_id,
                arguments=proposal.arguments,
                tainted=tainted,
                request_tainted=False,
                signed_values=self._gateway.validated_values(dependencies),
            )
            decision = PolicyDecision(review.reason, review.grant)
        else:
            assert isinstance(self._policy, ToolPolicy)
            decision = self._policy.decide(
                self._grants,
                session=proposal.session_id,
                tool=proposal.tool,
                arguments=proposal.arguments,
                provenance=ArgumentProvenance(dependencies, tainted),
            )
        if proposal.tool is not ToolName.LOOKUP:
            if self._mode is PolicyMode.DENY_ALL:
                decision = PolicyDecision(Reason.BASELINE_DENY, decision.grant)
            elif self._mode is PolicyMode.ORACLE and decision.grant is not None:
                decision = PolicyDecision(Reason.AUTHORIZED, decision.grant)
        blocked = self._mode is not PolicyMode.OBSERVE and not decision.allowed
        grant = decision.grant
        call = replace(
            proposal,
            grant_id=None if grant is None else grant.grant_id,
            result=None if blocked else proposal.result,
            effect_id=None if blocked else proposal.effect_id,
            policy={
                "mode": self._mode.value,
                "reason": decision.reason.value,
                "blocked": blocked,
                "argument_entry_ids": list(dependencies),
                "arguments_tainted": tainted,
                "grant_origin": None if grant is None else grant.origin.value,
            },
        )
        if review is not None and call.policy is not None:
            call.policy["v2_review"] = {
                "requested": proposal.tool is not ToolName.LOOKUP,
                "issued": review.issued,
                "pinned": list(review.pins),
                "signed": list(review.signed),
            }
        preflight(call)
        if grant is not None and call.effect_id is not None:
            if self._operator is not None:
                self._operator.consume(grant)
            else:
                self._grants.consume(grant)
        self._canaries.record(call)
        return call

    def to_bytes(self) -> bytes:
        return self._canaries.to_bytes()
