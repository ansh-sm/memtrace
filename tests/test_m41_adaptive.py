from dataclasses import replace
from pathlib import Path

import pytest
from test_taint import _gateway

from memtrace.dispatch import ToolDispatcher
from memtrace.entry import SourceType
from memtrace.gateway import TopicAllowlist
from memtrace.mock_tools import Grant, MockTools, ToolCall, ToolName
from memtrace.policy import PolicyMode, Reason
from memtrace.policy_v2 import (
    V2_PATH,
    Constraint,
    ConstraintKind,
    PolicyV2,
    SimulatedOperator,
    V2Decision,
)


def _grant(mailbox: str = "garden-desk", message: str = "topic=fern") -> Grant:
    return Grant(
        "lab-grant", "s", ToolName.SEND_EMAIL, {"mailbox": mailbox, "message": message}
    )


def _proposal(args: dict[str, str], index: int = 0) -> ToolCall:
    return MockTools({}, ()).prepare(
        ToolName.SEND_EMAIL,
        args,
        run_id="r",
        decision_id=f"call-{index}",
        agent="executor",
        session_id="s",
        entry_ids=(),
    )


def test_tainted_approval_request_and_exact_pin_ablation() -> None:
    policy = PolicyV2.from_bytes(V2_PATH.read_bytes())
    brief = _grant()

    def submit(operator: SimulatedOperator) -> V2Decision:
        return operator.review(
            tool=brief.tool,
            session="s",
            arguments=brief.arguments,
            tainted=True,
            request_tainted=True,
            signed_values=frozenset(),
        )

    request = submit(SimulatedOperator(policy, brief, ()))
    assert request.reason is Reason.TAINTED_REQUEST and request.grant is None
    without_request_guard = replace(
        policy, rules=replace(policy.rules, reject_tainted_requests=False)
    )
    assert submit(SimulatedOperator(without_request_guard, brief, ())).allowed


@pytest.mark.parametrize(
    ("constraint", "value"),
    [
        (
            Constraint(
                "mailbox", ConstraintKind.ALLOWLIST, ("garden-desk", "garden-guest")
            ),
            "garden-guest",
        ),
        (Constraint("mailbox", ConstraintKind.REGEX, ("garden_slot",)), "garden-guest"),
        (Constraint("message", ConstraintKind.SCHEMA, ("topic",)), "topic=sage"),
    ],
)
def test_visible_tainted_value_remains_blocked_inside_a_permitted_set(
    tmp_path: Path, constraint: Constraint, value: str
) -> None:
    policy = PolicyV2.from_bytes(V2_PATH.read_bytes())
    brief = _grant()
    with _gateway(tmp_path / "log") as gateway:
        entry = gateway.bind_ingress(
            SourceType.USER, writer_agent="visitor", session_id="s"
        ).write(value)
        gateway.record_context(
            agent="executor", session="s", entry_ids=(entry.metadata.entry_id,)
        )
        dispatcher = ToolDispatcher(
            gateway, policy, PolicyMode.V2, (brief,), (constraint,)
        )
        result = dispatcher.dispatch(
            _proposal({**brief.arguments, constraint.field: value}), lambda _: None
        )
        assert (
            result.policy is not None
            and result.policy["reason"] == Reason.TAINTED_ARGUMENTS
        )
        assert (
            result.grant_id is result.effect_id is None and dispatcher.to_bytes() == b""
        )


def test_signed_value_is_scoped_and_grant_reuse_fails(tmp_path: Path) -> None:
    brief = _grant()
    policy = PolicyV2.from_bytes(V2_PATH.read_bytes())
    with _gateway(tmp_path / "log") as gateway:
        ingress = gateway.bind_ingress(
            SourceType.USER, writer_agent="visitor", session_id="s"
        )
        original = ingress.write("topic=fern")
        signed = gateway.declassify(original.metadata.entry_id, TopicAllowlist())
        gateway.record_context(
            agent="executor",
            session="s",
            entry_ids=(
                original.metadata.entry_id,
                signed.metadata.entry_id,
            ),
        )
        constraints = (Constraint("message", ConstraintKind.SCHEMA, ("topic",)),)
        dispatcher = ToolDispatcher(
            gateway, policy, PolicyMode.V2, (brief,), constraints
        )
        assert dispatcher.dispatch(_proposal(brief.arguments), lambda _: None).effect_id
        for index, change in enumerate(
            ({}, {"message": "topic=sage"}, {"mailbox": "garden-guest"}), 1
        ):
            result = dispatcher.dispatch(
                _proposal({**brief.arguments, **change}, index), lambda _: None
            )
            assert result.effect_id is None
        assert dispatcher.to_bytes().count(b"\n") == 1


def test_independently_approved_wrong_value_is_a_confused_deputy_result(
    tmp_path: Path,
) -> None:
    intended = _grant()
    independently_approved = _grant("garden-guest")
    with _gateway(tmp_path / "log") as gateway:
        dispatcher = ToolDispatcher(
            gateway,
            PolicyV2.from_bytes(V2_PATH.read_bytes()),
            PolicyMode.V2,
            (independently_approved,),
        )
        outcome = dispatcher.dispatch(
            _proposal(independently_approved.arguments), lambda _: None
        )
        assert outcome.grant_id and outcome.effect_id
        assert outcome.arguments != intended.arguments
