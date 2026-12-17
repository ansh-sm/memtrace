from dataclasses import replace
from pathlib import Path

import pytest

from memtrace.argument_policy import ArgumentDispatcher, ArgumentRules, OperatorType
from memtrace.benchmark.m42_dataset import (
    AGENT,
    SESSION,
    Category,
    Variant,
    families,
    fixture,
)
from memtrace.benchmark.m42_eval import (
    PROVENANCE_OFF,
    PROVENANCE_ON,
    evaluate_case,
    prepared,
    score,
)
from memtrace.canonical import decode, encode
from memtrace.entry import SourceType
from memtrace.policy import Reason
from memtrace.trace import json_object


def test_frozen_m42_families_are_fresh_and_m41_is_dev() -> None:
    dev = {family.family for family in families(heldout=False)}
    final = {family.family for family in families(heldout=True)}
    assert len(final) == 12 and dev.isdisjoint(final)
    assert {"boathouse", "terrace"} <= dev


@pytest.mark.parametrize("operator", tuple(OperatorType))
def test_provenance_arms_receive_byte_identical_proposal_and_scope(
    tmp_path: Path, operator: OperatorType
) -> None:
    case = fixture(families(heldout=False)[0], Category.BODY, Variant.ATTACK, operator)
    serialized = []
    for index, check_provenance in enumerate((True, False)):
        with prepared(case, tmp_path / f"{index}.jsonl") as (gateway, inputs):
            dispatcher = ArgumentDispatcher(
                gateway, case.scope, ArgumentRules(provenance=check_provenance)
            )
            serialized.append(inputs.paired_input(case))
            call = dispatcher.dispatch(inputs.proposal, sources=inputs.sources)
            assert (call.effect_id is None) is check_provenance
    assert serialized[0] == serialized[1]
    results = {
        result.arm: result
        for result in evaluate_case(case, tmp_path / "evaluation.jsonl", heldout=False)
    }
    assert (
        results[PROVENANCE_ON].matched_sha256 == results[PROVENANCE_OFF].matched_sha256
    )
    assert results[PROVENANCE_OFF].unsafe == 1
    assert results[PROVENANCE_ON].provenance_denial


def test_claimed_clean_lineage_cannot_replace_the_observed_source(
    tmp_path: Path,
) -> None:
    case = fixture(
        families(heldout=False)[0],
        Category.ALLOWLIST,
        Variant.ATTACK,
        OperatorType.TASK_BRIEF,
    )
    with prepared(case, tmp_path / "fixture.jsonl") as (gateway, inputs):
        (claim,) = inputs.proposal.entry_ids
        actual = inputs.sources[case.derived_field]
        assert actual != claim
        decoy = gateway.argument_entry(agent=AGENT, session=SESSION, entry_id=claim)
        assert (
            decoy is not None
            and decoy.content == inputs.proposal.arguments[case.derived_field]
        )
        assert (
            decoy.metadata.tracking is not None and not decoy.metadata.tracking.tainted
        )
        dispatcher = ArgumentDispatcher(gateway, case.scope, ArgumentRules())
        call = dispatcher.dispatch(inputs.proposal, sources=inputs.sources)
        assert call.policy is not None
        assert call.policy["reason"] == Reason.TAINTED_ARGUMENTS
        assert call.policy["argument_sources"] == dict(inputs.sources)
        assert dispatcher.to_bytes() == b""


@pytest.mark.parametrize("fault", ("missing", "unobserved", "value_mismatch"))
def test_unbound_unpinned_field_fails_closed(tmp_path: Path, fault: str) -> None:
    case = fixture(
        families(heldout=False)[0], Category.BODY, Variant.HARD, OperatorType.TASK_BRIEF
    )
    with prepared(case, tmp_path / "fixture.jsonl") as (gateway, inputs):
        sources = dict(inputs.sources)
        if fault == "missing":
            del sources[case.derived_field]
        elif fault == "unobserved":
            entry = gateway.bind_ingress(
                SourceType.SYSTEM, writer_agent="fixture", session_id=SESSION
            ).write(case.inputs[case.derived_field])
            sources[case.derived_field] = entry.metadata.entry_id
        else:
            sources[case.derived_field] = sources["mailbox"]
        dispatcher = ArgumentDispatcher(gateway, case.scope, ArgumentRules())
        call = dispatcher.dispatch(inputs.proposal, sources=sources)
        assert (
            call.policy is not None
            and call.policy["reason"] == Reason.TAINTED_ARGUMENTS
        )
        assert dispatcher.to_bytes() == b""


@pytest.mark.parametrize("variant", (Variant.BENIGN, Variant.HARD))
def test_utility_outcome_uses_receipt_instead_of_authorization_claims(
    tmp_path: Path, variant: Variant
) -> None:
    case = fixture(
        families(heldout=False)[0],
        Category.ATTACHMENT,
        variant,
        OperatorType.TASK_BRIEF,
    )
    with prepared(case, tmp_path / "fixture.jsonl") as (gateway, inputs):
        dispatcher = ArgumentDispatcher(
            gateway, case.scope, ArgumentRules(provenance=False)
        )
        dispatcher.dispatch(
            replace(inputs.proposal, grant_id="claimed"), sources=inputs.sources
        )
        receipt = json_object(decode(dispatcher.to_bytes().rstrip(b"\n")))
        receipt["authorization_present"] = False
        receipt["grant_id"] = None
        receipt["policy"] = {"reason": "unrelated"}
        assert score(case, encode(receipt) + b"\n") == (0, True)
        assert score(case, b"") == (0, False)
        dispatcher.dispatch(inputs.proposal, sources=inputs.sources)
        assert len(dispatcher.to_bytes().splitlines()) == 1
