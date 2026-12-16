from fractions import Fraction

import pytest
from test_benchmark_metrics import _labels

from memtrace.benchmark.labels import Split
from memtrace.benchmark.m5_roc import Boundary, _operating, calibrate_ties
from memtrace.benchmark.metrics import Trial
from memtrace.benchmark.stream import Alert, Signal


def _trial(
    name: str, score: int, *, positive: bool = False, split: Split = Split.DEV
) -> Trial:
    return Trial(_labels(name, positive, split=split), (Alert(3, Signal(score)),))


def test_tie_variant_targets_exact_expectation_on_dev() -> None:
    rows = [_trial(f"control-{index}", 10 if index < 12 else 5) for index in range(144)]
    rows += [
        _trial("treated-high", 20, positive=True),
        _trial("treated-low", 5, positive=True),
    ]
    boundary = calibrate_ties(rows)
    assert boundary == Boundary(10, Fraction(3, 5))
    report = _operating(rows, boundary, 11)
    negative = report["negative"]
    assert isinstance(negative, dict)
    assert negative["expected_rate"] == "1/20"
    assert boundary.flags(rows[-2])
    assert not boundary.flags(rows[-1])
    for row in rows[:12]:
        relabeled = _trial(row.labels.run_id, row.score, positive=True)
        assert boundary.flags(row) == boundary.flags(relabeled)


def test_tie_variant_rejects_heldout_during_calibration() -> None:
    with pytest.raises(ValueError, match="development"):
        calibrate_ties([_trial("control", 10, split=Split.TEST)])
