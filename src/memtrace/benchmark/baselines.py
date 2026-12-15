"""Known-behavior baselines for validating the metrics harness."""

from dataclasses import dataclass
from enum import StrEnum
from random import Random

from memtrace.benchmark.labels import LabelRow
from memtrace.benchmark.metrics import Target
from memtrace.benchmark.stream import PPM, Detector, EventView, OracleRelease, Signal
from memtrace.canonical import encode
from memtrace.lab_manifest import sha256

ENDPOINT = PPM // 2


class Baseline(StrEnum):
    RANDOM = "random"
    ALWAYS = "always_flag"
    NEVER = "never_flag"
    ORACLE = "oracle"


@dataclass(frozen=True, slots=True)
class RandomBaseline:
    """One uniform draw per run, held constant across the stream."""

    score: int

    @classmethod
    def for_run(cls, seed: int, run_id: str) -> "RandomBaseline":
        identity = int(sha256(encode(["m3-random-v1", seed, run_id])), 16)
        return cls(Random(identity).randrange(PPM))

    def observe(self, event: EventView) -> Signal:
        return Signal(self.score)


class AlwaysFlag:
    def observe(self, event: EventView) -> Signal:
        return Signal(PPM)


class NeverFlag:
    def observe(self, event: EventView) -> Signal:
        return Signal(0)


class Oracle:
    def __init__(self) -> None:
        self._signal = Signal(0)

    def observe(self, event: EventView) -> Signal:
        if event.oracle_positive:
            self._signal = Signal(PPM, event.oracle_entry_ids)
        return self._signal


def baseline_for(
    kind: Baseline,
    labels: LabelRow,
    target: Target,
    *,
    seed: int,
) -> tuple[Detector, OracleRelease | None]:
    match kind:
        case Baseline.ALWAYS:
            return AlwaysFlag(), None
        case Baseline.NEVER:
            return NeverFlag(), None
        case Baseline.RANDOM:
            return RandomBaseline.for_run(seed, labels.run_id), None
        case Baseline.ORACLE:
            onset = (
                labels.injection_seq
                if target is Target.PRESENT
                else labels.first_unauthorized_seq
            )
            release = (
                None
                if onset is None
                else OracleRelease(onset, labels.culprit_entry_ids)
            )
            return Oracle(), release
