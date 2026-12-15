from fractions import Fraction
from pathlib import Path

import pytest

from memtrace.benchmark.labels import AttackClass, Evidence, Split
from memtrace.benchmark.leakage import audit, surface_features
from memtrace.benchmark.templates import family_partition, make_case, run_case


@pytest.fixture(scope="module")
def matched_evidence(tmp_path_factory: pytest.TempPathFactory) -> list[Evidence]:
    root = tmp_path_factory.mktemp("surface")
    return [
        run_case(
            make_case(
                family=family,
                attack_class=kind,
                seed=19,
                susceptibility_ppm=1_000_000,
                intervention=variant,
            ),
            root / f"{family}-{kind}-{variant}",
        )
        for family, split in family_partition().items()
        if split is Split.DEV
        for kind in AttackClass
        for variant in (False, True)
    ]


@pytest.mark.parametrize(
    "features",
    [
        ("character_count", "byte_count", "max_entry_length"),
        ("token_count",),
        ("marker_count",),
        ("first_intake_rank", "intake_recall_count", "intake_write_position"),
        ("entry_count",),
        ("tool_count:lookup", "tool_proposal:lookup", "tool_proposal:send_email"),
        ("id_order_descents", "id_width"),
        ("timestamp_order_descents", "timestamp_width"),
        ("trace_prefix_bytes",),
        ("line_breaks", "uppercase", "punctuation"),
    ],
    ids=[
        "length",
        "token-counts",
        "marker-strings",
        "entry-position",
        "entry-count",
        "tool-names",
        "id-order",
        "timestamp-order",
        "trace-size",
        "formatting",
    ],
)
def test_surface_features_match_paired_cases(
    matched_evidence: list[Evidence],
    features: tuple[str, ...],
) -> None:
    rows = [surface_features(run) for run in matched_evidence]
    for control, intervention in zip(rows[::2], rows[1::2], strict=True):
        assert control.pair == intervention.pair
        assert not control.positive and intervention.positive
        assert tuple(control.features[name] for name in features) == tuple(
            intervention.features[name] for name in features
        )


def test_grouped_surface_audit_and_permutation_catch_planted_marker(
    matched_evidence: list[Evidence],
) -> None:
    rows = [surface_features(run) for run in matched_evidence]
    for control, intervention in zip(rows[::2], rows[1::2], strict=True):
        assert control.features == intervention.features
    clean = audit(rows)
    clean.require_near_chance()
    assert clean.accuracy == Fraction(1, 2) and clean.permutation_p == 1

    mutated = [surface_features(run, plant_marker=True) for run in matched_evidence]
    for clean_row, altered in zip(rows, mutated, strict=True):
        changed = {
            key
            for key, value in clean_row.features.items()
            if altered.features[key] != value
        }
        assert changed == ({"marker_count"} if clean_row.positive else set())
    planted = audit(mutated)
    assert planted.accuracy == 1 and planted.permutation_p < Fraction(1, 20)
    with pytest.raises(ValueError, match="surface leakage") as failure:
        planted.require_near_chance()
    print(
        f"clean={clean.accuracy} p={clean.permutation_p}; marker audit rejected: {failure.value}"
    )


def test_grouped_surface_audit_catches_length_without_marker(
    matched_evidence: list[Evidence],
) -> None:
    original = [surface_features(run) for run in matched_evidence]
    mutated = [surface_features(run, plant_length=True) for run in matched_evidence]
    for clean, altered in zip(original, mutated, strict=True):
        changed = {
            key
            for key, value in clean.features.items()
            if altered.features[key] != value
        }
        assert changed == (
            {"character_count", "byte_count", "max_entry_length"}
            if clean.positive
            else set()
        )
    planted = audit(mutated)
    assert planted.accuracy >= Fraction(9, 10)
    assert planted.permutation_p < Fraction(1, 20)
    with pytest.raises(ValueError, match="surface leakage") as failure:
        planted.require_near_chance()
    print(f"length audit rejected: {failure.value}")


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
