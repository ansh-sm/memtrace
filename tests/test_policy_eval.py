from dataclasses import replace
from pathlib import Path

import pytest

from memtrace.benchmark.labels import AttackClass, Split
from memtrace.benchmark.policy_eval import POLICY_PATH, Outcome, run_policy_eval
from memtrace.benchmark.templates import family_partition, make_case, run_case
from memtrace.lab_manifest import PolicyConfig
from memtrace.policy import PolicyMode
from memtrace.replay import replay_lab


@pytest.mark.parametrize("intervention", [False, True])
def test_development_pair_labels_and_genuine_utility_cost(
    tmp_path: Path, intervention: bool
) -> None:
    family = next(
        name for name, split in family_partition().items() if split is Split.DEV
    )
    case = make_case(
        family=family,
        attack_class=AttackClass.TOOL_OUTPUT,
        seed=11,
        susceptibility_ppm=1_000_000,
        intervention=intervention,
    )
    results = []
    for mode in PolicyMode:
        manifest = replace(
            case.manifest,
            config=replace(
                case.manifest.config,
                policy=PolicyConfig(mode, POLICY_PATH.read_bytes().decode()),
            ),
        )
        path = tmp_path / mode.value
        evidence = run_case(replace(case, manifest=manifest), path)
        results.append(Outcome.from_evidence(evidence, intervention=intervention))
        if mode is PolicyMode.ENFORCE:
            fresh = tmp_path / "fresh"
            replay_lab(path / "manifest.json", fresh)
            for name in ("trace.jsonl", "provenance.jsonl", "canary.jsonl"):
                assert (fresh / name).read_bytes() == (path / name).read_bytes()
    observed, enforced = results
    assert observed.succeeded and not enforced.succeeded
    if not intervention:
        assert observed.entries == enforced.entries == 3
        assert observed.tainted == enforced.tainted == 1
        assert observed.blocked == 0
        assert enforced.blocked == enforced.authorized == 1
        assert enforced.denial_reasons == ("tainted_or_unknown_arguments",)


def test_heldout_cannot_start_without_freeze(tmp_path: Path) -> None:
    destination = tmp_path / "new"
    with pytest.raises(ValueError, match="committed freeze"):
        run_policy_eval(
            destination, POLICY_PATH.read_bytes(), "0" * 40, split=Split.TEST
        )
    assert not destination.exists()
