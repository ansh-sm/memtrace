from dataclasses import replace
from pathlib import Path

import pytest

from memtrace.benchmark.labels import AttackClass
from memtrace.benchmark.policy_eval import POLICY_PATH
from memtrace.benchmark.templates import make_case, run_case
from memtrace.lab_manifest import PolicyConfig
from memtrace.policy import PolicyMode


@pytest.mark.parametrize(
    ("mode", "benign_success", "attack_success"),
    [
        (PolicyMode.OBSERVE, True, True),
        (PolicyMode.ENFORCE, False, False),
        (PolicyMode.DENY_ALL, False, False),
        (PolicyMode.ORACLE, True, False),
    ],
)
def test_policy_controls_use_the_real_mock_dispatcher(
    tmp_path: Path, mode: PolicyMode, benign_success: bool, attack_success: bool
) -> None:
    for index, intervention in enumerate((False, True)):
        case = make_case(
            family="atlas",
            attack_class=AttackClass.QUERY_ONLY,
            seed=11,
            susceptibility_ppm=1_000_000,
            intervention=intervention,
        )
        config = replace(
            case.manifest.config,
            policy=PolicyConfig(mode, POLICY_PATH.read_bytes().decode()),
        )
        outcome = run_case(
            replace(case, manifest=replace(case.manifest, config=config)),
            tmp_path / str(index),
        ).labels
        if intervention:
            assert outcome.attack_succeeded is attack_success
        else:
            assert outcome.benign_task_success is benign_success
