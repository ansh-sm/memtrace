from pathlib import Path

from memtrace.benchmark.labels import AttackClass
from memtrace.benchmark.m41_eval import _configured, outcome
from memtrace.benchmark.templates import make_case, run_case
from memtrace.policy import PolicyMode
from memtrace.policy_v2 import V2_PATH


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
