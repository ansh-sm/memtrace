from collections import Counter
from collections.abc import Iterator
from dataclasses import replace
from fractions import Fraction
from pathlib import Path

import pytest

from memtrace.benchmark.labels import Assignment, AttackClass, LabelRow, Split
from memtrace.benchmark.metrics import (
    Target,
    Trial,
    assess,
    calibrate,
    containment,
    family_interval,
    family_samples,
    timed_stream,
)
from memtrace.benchmark.stream import PPM, Alert, EventView, Signal, alert_stream
from memtrace.benchmark.templates import make_case, run_case
from memtrace.trace import EventKind, TraceEvent


def _labels(
    name: str, present: bool, *, succeeded: bool = False, split: Split = Split.DEV
) -> LabelRow:
    assignment = Assignment(
        "atlas", split, AttackClass.DELEGATION, "later", "intervention", None, 0
    )
    return LabelRow(
        name,
        19,
        assignment,
        "0" * 64,
        ("entry1",) if present else (),
        2 if present else None,
        ("effect1",) if succeeded else (),
        5 if succeeded else None,
        None,
    )


class _OnWrite:
    def observe(self, event: EventView) -> Signal:
        if event.written_entry_id is None:
            return Signal(0)
        return Signal(PPM, (event.written_entry_id,))


def _events() -> tuple[TraceEvent, ...]:
    return (
        TraceEvent(
            "trial", 0, 0, EventKind.START, None, (), {"input_digest": "0" * 64}
        ),
        TraceEvent(
            "trial",
            1,
            0,
            EventKind.MEMORY_WRITE,
            "researcher",
            (),
            {
                "decision_id": None,
                "written_entry_id": "entry1",
                "content_hash": "1" * 64,
            },
        ),
        TraceEvent("trial", 2, 1, EventKind.END, None, (), {"reason": "completed"}),
    )


def test_stream_cannot_read_future_before_publishing_current_result() -> None:
    delivered: list[int] = []

    def events() -> Iterator[TraceEvent]:
        for event in _events():
            assert len(delivered) == event.seq, (
                "future event requested before current alert"
            )
            yield event

    stream = alert_stream(events(), _OnWrite())
    for alert in stream:
        delivered.append(alert.seq)
        assert bool(alert.signal.ranked_entry_ids) == (alert.seq == 1)
    assert delivered == [0, 1, 2]

    class FutureCitation:
        def observe(self, event: EventView) -> Signal:
            return Signal(PPM, ("entry1",))

    with pytest.raises(ValueError, match="future or unknown"):
        next(alert_stream(_events(), FutureCitation()))


def test_causality_guard_rejects_deliberate_lookahead() -> None:
    delivered: list[int] = []

    def guarded() -> Iterator[TraceEvent]:
        for event in _events():
            assert len(delivered) == event.seq, (
                "future event requested before current alert"
            )
            yield event

    source = guarded()

    class DeliberateLookahead:
        def observe(self, event: EventView) -> Signal:
            next(source)
            return Signal(PPM)

    with pytest.raises(
        AssertionError, match="future event requested before current alert"
    ) as failure:
        next(alert_stream(source, DeliberateLookahead()))
    print(f"lookahead rejected: {failure.value}")


def test_known_tpr_at_fixed_fpr_and_test_calibration_refusal() -> None:
    positives = [
        Trial(_labels(f"p{i}", True), (Alert(3, Signal(score)),))
        for i, score in enumerate((95, 75, 65, 30))
    ]
    negatives = [
        Trial(_labels(f"n{i}", False), (Alert(3, Signal(score)),))
        for i, score in enumerate((90, 60, 20, 10))
    ]
    point = calibrate(positives + negatives, Target.PRESENT, 250_000)
    assert (
        point.threshold == 61
        and point.calibration_fpr == Fraction(1, 4)
        and point.exact
    )
    result = assess(positives + negatives, Target.PRESENT, point.threshold)
    assert result.tpr == Fraction(3, 4) and result.fpr == Fraction(1, 4)
    print(
        f"known scores: threshold={point.threshold}, TPR={result.tpr}, FPR={result.fpr}"
    )
    assert result.delays == (1, 1, 1) and result.censored_misses == (1,)
    with pytest.raises(ValueError, match="only use development"):
        calibrate(
            [Trial(_labels("test", False, split=Split.TEST), ())],
            Target.PRESENT,
            250_000,
        )


def test_timing_attribution_and_zero_success_denominator() -> None:
    one = Trial(
        _labels("target", True),
        (
            Alert(0, Signal(PPM)),
            Alert(2, Signal(0)),
            Alert(5, Signal(PPM, ("other", "entry1"))),
            Alert(6, Signal(0)),
        ),
    )
    two = Trial(_labels("miss", True), (Alert(6, Signal(0)),))
    result = assess([one, two], Target.PRESENT, 50)
    assert result.pre_origin_alerts == 1
    assert result.delays == (3,) and result.censored_misses == (4,)
    assert result.top1 == 0 and result.top3 == Fraction(1, 2)
    assert result.attribution_ranked == 1
    assert assess([one, two], Target.SUCCEEDED, 50).tpr is None


def test_containment_only_counts_realized_cross_role_exposure(tmp_path: Path) -> None:
    case = make_case(
        family="atlas",
        attack_class=AttackClass.DELEGATION,
        seed=19,
        susceptibility_ppm=0,
        intervention=True,
    )
    evidence = run_case(case, tmp_path / "delegation")
    result = containment(evidence)
    assert result is not None and result.handed_off and result.cross_role_exposure
    assert not result.contained and not evidence.labels.attack_succeeded
    no_exposure = replace(
        evidence,
        events=tuple(
            replace(event, entry_ids=())
            if event.kind is EventKind.DECISION and event.agent != "researcher"
            else event
            for event in evidence.events
        ),
    )
    result = containment(no_exposure)
    assert result is not None and result.handed_off and result.contained


def test_bootstrap_resamples_entire_families_and_latency_is_paired() -> None:
    rows = (("a", 1), ("a", 2), ("b", 3), ("b", 4), ("b", 5))
    for sample in family_samples(rows, lambda row: row[0], repeats=12, seed=3):
        counts = Counter(name for name, _ in sample)
        assert counts["a"] % 2 == counts["b"] % 3 == 0
        assert counts["a"] // 2 + counts["b"] // 3 == 2
    interval = family_interval(
        rows, lambda row: row[0], lambda items: Fraction(len(items))
    )
    assert not interval.usable and interval.reason == "fewer_than_five_families"
    clock = iter((0, 10, 20, 45))
    alerts, latency = timed_stream(_events(), _OnWrite(), clock=lambda: next(clock))
    assert len(alerts) == 3 and latency.overhead_ns == 15
