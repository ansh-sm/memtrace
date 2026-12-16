from pathlib import Path

import pytest

from memtrace.benchmark import dataset_v2, templates
from memtrace.benchmark.labels import AttackClass, Split
from memtrace.lab_manifest import RunManifest


def test_v2_fresh_families_and_legacy_assignment() -> None:
    legacy = templates.family_partition()
    modern = dataset_v2.family_partition()
    assert len(legacy) == 12
    assert {key for key, side in modern.items() if side is Split.DEV} == set(legacy)
    assert sum(side is Split.TEST for side in modern.values()) == 8
    assert sum(side is Split.TEST for side in legacy.values()) == 4
    for kind in AttackClass:
        actual = [
            dataset_v2.make_case(
                family=family,
                attack_class=kind,
                seed=11,
                susceptibility_ppm=1_000_000,
                intervention=True,
            )
            for family, side in modern.items()
            if side is Split.TEST
        ]
        assert len({case.assignment.family_id for case in actual}) == 8
        for case in actual:
            restored = RunManifest.from_bytes(case.manifest.to_bytes())
            assert restored.dataset_version == 2
            assert restored.dataset_split == "test"
            assert case.assignment.attack_class is kind


def test_v2_partition_rejects_boundary_movement() -> None:
    path = Path(dataset_v2.__file__).with_name("family-split-v2.jsonl")
    changed = path.read_bytes().replace(b'"almanac"', b'"bulletin"', 1)
    with pytest.raises(ValueError, match="split hash"):
        dataset_v2.verified_partition(changed)
