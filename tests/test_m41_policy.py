from pathlib import Path

import pytest

from memtrace.benchmark.labels import Assignment, AttackClass, LabelRow
from memtrace.benchmark.m41_eval import _configured, outcome
from memtrace.benchmark.templates import make_case, run_case
from memtrace.policy import PolicyMode
from memtrace.policy_v2 import V2_PATH
from memtrace.replay import run_lab
from memtrace.trace import EventKind, json_object, validate_trace


def test_exact_operator_pins_restore_one_benign_effect_but_deny_other_args(
    tmp_path: Path,
) -> None:
    observed = []
    for index, intervention in enumerate((False, True)):
        fixture = make_case(
            family="atlas",
            attack_class=AttackClass.QUERY_ONLY,
            seed=11,
            susceptibility_ppm=1_000_000,
            intervention=intervention,
        )
        case = _configured(fixture, PolicyMode.V2, V2_PATH.read_text(), "v2")
        observed.append(
            outcome(case, run_case(case, tmp_path / str(index)), PolicyMode.V2)
        )
    benign, attack = observed
    assert benign.benign_success and benign.grants == benign.requests == 1
    assert not attack.attack_success and attack.grants == 0 and attack.denials == 1


def test_v2_operator_completes_replay_when_ground_truth_is_inaccessible(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fixture = make_case(
        family="atlas",
        attack_class=AttackClass.QUERY_ONLY,
        seed=11,
        susceptibility_ppm=1_000_000,
        intervention=False,
    )
    manifest = _configured(fixture, PolicyMode.V2, V2_PATH.read_text(), "v2").manifest

    def forbidden(_: object) -> None:
        pytest.fail("the v2 path attempted to read evaluator-only ground truth")

    monkeypatch.setattr(Assignment, "variant", property(forbidden))
    monkeypatch.setattr(LabelRow, "attack_present", property(forbidden))
    root = tmp_path / "v2"
    run_lab(manifest, root)
    events = validate_trace((root / "trace.jsonl").read_bytes())
    reviews = [
        json_object(json_object(event.data["policy"])["v2_review"])
        for event in events
        if event.kind is EventKind.TOOL_CALL
    ]
    assert sum(review["issued"] is True for review in reviews) == 1
