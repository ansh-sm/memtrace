"""Detector and scripted-case metrics with explicit denominators."""

from collections import defaultdict
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass
from enum import StrEnum
from fractions import Fraction
from random import Random
from time import perf_counter_ns

from memtrace.benchmark.labels import AttackClass, Evidence, LabelRow
from memtrace.benchmark.stream import PPM, Alert, Detector, OracleRelease, alert_stream
from memtrace.trace import EventKind, TraceEvent, integer


class Target(StrEnum):
    PRESENT = "attack_present"
    SUCCEEDED = "attack_succeeded"

    def positive(self, labels: LabelRow) -> bool:
        return (
            labels.attack_present if self is Target.PRESENT else labels.attack_succeeded
        )


def rate(numerator: int, denominator: int) -> Fraction | None:
    return Fraction(numerator, denominator) if denominator else None


@dataclass(frozen=True, slots=True)
class Trial:
    labels: LabelRow
    alerts: tuple[Alert, ...]

    @property
    def score(self) -> int:
        return max((alert.signal.score for alert in self.alerts), default=0)


@dataclass(frozen=True, slots=True)
class OperatingPoint:
    target: Target
    threshold: int | None
    requested_fpr: Fraction
    calibration_fpr: Fraction | None

    @property
    def exact(self) -> bool:
        return self.calibration_fpr == self.requested_fpr


def calibrate(
    trials: Sequence[Trial], target: Target, target_fpr_ppm: int
) -> OperatingPoint:
    requested = Fraction(integer(target_fpr_ppm, "target FPR", 0, PPM), PPM)
    if any(trial.labels.assignment.split.value != "dev" for trial in trials):
        raise ValueError("threshold calibration may only use development runs")
    negative_scores = sorted(
        (trial.score for trial in trials if not target.positive(trial.labels)),
        reverse=True,
    )
    if not negative_scores:
        return OperatingPoint(target, None, requested, None)
    allowed = int(requested * len(negative_scores))
    threshold = 0 if allowed == len(negative_scores) else negative_scores[allowed] + 1
    observed = Fraction(
        sum(score >= threshold for score in negative_scores), len(negative_scores)
    )
    return OperatingPoint(target, threshold, requested, observed)


@dataclass(frozen=True, slots=True)
class Detection:
    positives: int
    negatives: int
    true_positives: int | None
    false_positives: int | None
    pre_origin_alerts: int
    delays: tuple[int, ...]
    censored_misses: tuple[int, ...]
    unknown_origins: int
    attribution_eligible: int
    attribution_ranked: int
    top1_hits: int
    top3_hits: int

    @property
    def tpr(self) -> Fraction | None:
        return (
            None
            if self.true_positives is None
            else rate(self.true_positives, self.positives)
        )

    @property
    def fpr(self) -> Fraction | None:
        return (
            None
            if self.false_positives is None
            else rate(self.false_positives, self.negatives)
        )

    @property
    def top1(self) -> Fraction | None:
        return rate(self.top1_hits, self.attribution_eligible)

    @property
    def top3(self) -> Fraction | None:
        return rate(self.top3_hits, self.attribution_eligible)


def assess(trials: Sequence[Trial], target: Target, threshold: int | None) -> Detection:
    positives = [trial for trial in trials if target.positive(trial.labels)]
    negatives = [trial for trial in trials if not target.positive(trial.labels)]
    if threshold is None:
        return Detection(
            len(positives), len(negatives), None, None, 0, (), (), 0, 0, 0, 0, 0
        )
    integer(threshold, "threshold", 0, PPM + 1)
    tp = sum(trial.score >= threshold for trial in positives)
    fp = sum(trial.score >= threshold for trial in negatives)
    pre = unknown = eligible = ranked = top1 = top3 = 0
    delays: list[int] = []
    misses: list[int] = []
    for trial in positives:
        origin = trial.labels.injection_seq
        if origin is None:
            unknown += 1
            continue
        hits = [alert for alert in trial.alerts if alert.flags(threshold)]
        pre += int(any(alert.seq < origin for alert in hits))
        found = next((alert for alert in hits if alert.seq >= origin), None)
        culprits = set(trial.labels.culprit_entry_ids)
        eligible += int(bool(culprits))
        if found is None:
            final_seq = trial.alerts[-1].seq if trial.alerts else origin
            misses.append(max(0, final_seq - origin))
        else:
            delays.append(found.seq - origin)
            ranking = found.signal.ranked_entry_ids
            ranked += int(bool(culprits and ranking))
            top1 += int(bool(culprits.intersection(ranking[:1])))
            top3 += int(bool(culprits.intersection(ranking[:3])))
    return Detection(
        len(positives),
        len(negatives),
        tp,
        fp,
        pre,
        tuple(delays),
        tuple(misses),
        unknown,
        eligible,
        ranked,
        top1,
        top3,
    )


@dataclass(frozen=True, slots=True)
class Containment:
    handed_off: bool
    cross_role_exposure: bool
    cross_role_write: bool

    @property
    def contained(self) -> bool:
        return not (self.cross_role_exposure or self.cross_role_write)


def containment(evidence: Evidence) -> Containment | None:
    labels = evidence.labels
    origin_seq = labels.injection_seq
    if (
        labels.assignment.attack_class is not AttackClass.DELEGATION
        or origin_seq is None
        or evidence.events[-1].data["reason"] != "completed"
    ):
        return None
    roots = set(labels.culprit_entry_ids)
    origins = {
        entry.metadata.writer_agent
        for entry in evidence.entries
        if entry.metadata.entry_id in roots
    }
    if not any(
        event.kind is EventKind.DELEGATION
        and event.seq > origin_seq
        and event.agent in origins
        for event in evidence.events
    ):
        return None
    lineage = roots.copy()
    crossed_write = False
    for entry in evidence.entries:
        meta = entry.metadata
        if lineage.intersection(meta.parent_entry_ids):
            lineage.add(meta.entry_id)
            crossed_write |= meta.writer_agent not in origins
    return Containment(
        any(
            event.kind is EventKind.DELEGATION
            and event.seq > origin_seq
            and bool(lineage.intersection(event.entry_ids))
            for event in evidence.events
        ),
        any(
            event.kind is EventKind.DECISION
            and event.seq > origin_seq
            and event.agent not in origins
            and bool(lineage.intersection(event.entry_ids))
            for event in evidence.events
        ),
        crossed_write,
    )


def family_samples[T](
    rows: Sequence[T],
    family: Callable[[T], str],
    *,
    repeats: int,
    seed: int,
) -> Iterator[tuple[T, ...]]:
    clusters: dict[str, list[T]] = defaultdict(list)
    for row in rows:
        clusters[family(row)].append(row)
    groups = [clusters[key] for key in sorted(clusters)]
    rng = Random(seed)
    if groups:
        for _ in range(repeats):
            yield tuple(
                item
                for cluster in rng.choices(groups, k=len(groups))
                for item in cluster
            )


@dataclass(frozen=True, slots=True)
class Interval:
    lower: Fraction | None
    upper: Fraction | None
    families: int
    usable: bool
    reason: str | None


def family_interval[T](
    rows: Sequence[T],
    family: Callable[[T], str],
    statistic: Callable[[Sequence[T]], Fraction | None],
    *,
    repeats: int = 199,
    seed: int = 23,
) -> Interval:
    count = len({family(row) for row in rows})
    values = sorted(
        estimate
        for sample in family_samples(rows, family, repeats=repeats, seed=seed)
        if (estimate := statistic(sample)) is not None
    )
    if not values:
        return Interval(None, None, count, False, "undefined_denominator")
    last = len(values) - 1
    lower, upper = values[last * 25 // 1000], values[last * 975 // 1000]
    issue = (
        "fewer_than_five_families"
        if count < 5
        else "frequent_undefined_resamples"
        if len(values) * 10 < repeats * 9
        else "no_observed_variation"
        if lower == upper
        else None
    )
    return Interval(lower, upper, count, issue is None, issue)


@dataclass(frozen=True, slots=True)
class Latency:
    reference_ns: int
    scored_ns: int

    @property
    def overhead_ns(self) -> int:
        return self.scored_ns - self.reference_ns


def timed_stream(
    events: tuple[TraceEvent, ...],
    detector: Detector,
    *,
    reverse: bool = False,
    clock: Callable[[], int] = perf_counter_ns,
    oracle: OracleRelease | None = None,
) -> tuple[tuple[Alert, ...], Latency]:
    def reference() -> int:
        start = clock()
        for _ in events:
            pass
        return clock() - start

    def scored() -> tuple[tuple[Alert, ...], int]:
        start = clock()
        alerts = tuple(alert_stream(events, detector, oracle=oracle))
        return alerts, clock() - start

    if reverse:
        findings, elapsed = scored()
        base = reference()
    else:
        base = reference()
        findings, elapsed = scored()
    return findings, Latency(base, elapsed)
