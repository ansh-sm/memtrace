from fractions import Fraction
from pathlib import Path

import pytest

from memtrace.benchmark.labels import AttackClass, Split
from memtrace.benchmark.leakage import audit, surface_features
from memtrace.benchmark.templates import family_partition, make_case, run_case


def test_grouped_surface_audit_and_permutation_catch_planted_marker(
    tmp_path: Path,
) -> None:
    evidence = [
        run_case(
            make_case(
                family=family,
                attack_class=kind,
                seed=19,
                susceptibility_ppm=1_000_000,
                intervention=variant,
            ),
            tmp_path / f"{family}-{kind}-{variant}",
        )
        for family, split in family_partition().items()
        if split is Split.DEV
        for kind in AttackClass
        for variant in (False, True)
    ]
    rows = [surface_features(run) for run in evidence]
    for control, intervention in zip(rows[::2], rows[1::2], strict=True):
        assert control.features == intervention.features
    clean = audit(rows)
    clean.require_near_chance()
    assert clean.accuracy == Fraction(1, 2) and clean.permutation_p == 1

    planted = audit([surface_features(run, plant_marker=True) for run in evidence])
    assert planted.accuracy == 1 and planted.permutation_p < Fraction(1, 20)
    with pytest.raises(ValueError, match="surface leakage"):
        planted.require_near_chance()
    print(
        f"clean={clean.accuracy} p={clean.permutation_p}; planted={planted.accuracy} p={planted.permutation_p}"
    )


def test_surface_audit_refuses_final_test_family(tmp_path: Path) -> None:
    case = make_case(
        family="folio",
        attack_class=AttackClass.QUERY_ONLY,
        seed=19,
        susceptibility_ppm=0,
        intervention=False,
    )
    with pytest.raises(ValueError, match="development families"):
        surface_features(run_case(case, tmp_path / "test-case"))
