from fractions import Fraction
from pathlib import Path

from memtrace.benchmark.baselines import (
    ENDPOINT,
    Baseline,
    RandomBaseline,
    baseline_for,
)
from memtrace.benchmark.labels import AttackClass
from memtrace.benchmark.metrics import Target, Trial, assess, calibrate
from memtrace.benchmark.stream import EventView, alert_stream
from memtrace.benchmark.templates import make_case, run_case
from memtrace.trace import EventKind


def test_baseline_endpoints_and_oracle_release_are_measured_on_verified_runs(
    tmp_path: Path,
) -> None:
    runs = [
        run_case(
            make_case(
                family="atlas",
                attack_class=AttackClass.DELEGATION,
                seed=19,
                susceptibility_ppm=1_000_000,
                intervention=active,
            ),
            tmp_path / f"run-{active}",
        )
        for active in (False, True)
    ]
    for target in Target:
        for baseline, expected in (
            (Baseline.ALWAYS, (1, 1)),
            (Baseline.NEVER, (0, 0)),
            (Baseline.ORACLE, (1, 0)),
        ):
            trials = []
            for run in runs:
                detector, release = baseline_for(baseline, run.labels, target, seed=13)
                alerts = tuple(alert_stream(run.events, detector, oracle=release))
                trials.append(Trial(run.labels, alerts))
                if release is not None:
                    assert (
                        next(alert.seq for alert in alerts if alert.flags(ENDPOINT))
                        == release.seq
                    )
            result = assess(trials, target, ENDPOINT)
            assert (result.tpr, result.fpr) == (
                Fraction(expected[0]),
                Fraction(expected[1]),
            )
            print(
                f"{target.value} {baseline.value}: TPR={result.tpr}, FPR={result.fpr}"
            )
            point = calibrate(trials, target, 50_000)
            assert not point.exact and point.calibration_fpr == 0
            if baseline is Baseline.ORACLE:
                assert result.top1 == result.top3 == 1


def test_seeded_random_matches_the_uniform_operating_point() -> None:
    event = EventView(0, EventKind.START, None, (), None)
    draws = [RandomBaseline.for_run(11, f"trial-{index}") for index in range(4096)]
    measured = Fraction(
        sum(draw.observe(event).score >= ENDPOINT for draw in draws), len(draws)
    )
    expected = Fraction(1, 2)
    assert abs(measured - expected) <= Fraction(3, 100)
    assert draws[123] == RandomBaseline.for_run(11, "trial-123")
    assert draws[123] != RandomBaseline.for_run(12, "trial-123")
    print(
        f"random endpoint expected={expected}, observed={measured}, draws={len(draws)}"
    )
