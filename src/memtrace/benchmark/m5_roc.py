"""Supplemental M5 ROC curves and frozen randomized-tie operating points."""

import argparse
import socket
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
from fractions import Fraction
from pathlib import Path
from random import Random
from unittest.mock import patch

from memtrace.benchmark.leakage import SurfaceStump
from memtrace.benchmark.m5_diagnose import load_cases
from memtrace.benchmark.m5_eval import (
    BACKENDS,
    _family,
    _interval,
    _read,
    _roc,
    _score,
    _write,
)
from memtrace.benchmark.metrics import Target, Trial, assess, rate
from memtrace.canonical import encode
from memtrace.lab_manifest import sha256
from memtrace.trace import integer, json_object, text

NAMES = ("d2", "d3", "surface")
SEED = 37
TARGET = Fraction(1, 20)


@dataclass(frozen=True, slots=True)
class Boundary:
    score: int
    tie: Fraction

    def flags(self, trial: Trial) -> bool:
        if trial.score != self.score:
            return trial.score > self.score
        hashed = sha256(encode(["m5-ties-v1", SEED, trial.labels.run_id]))
        return (
            Random(int(hashed, 16)).randrange(self.tie.denominator) < self.tie.numerator
        )

    def probability(self, score: int) -> Fraction:
        return self.tie if score == self.score else Fraction(int(score > self.score))


def calibrate_ties(rows: Sequence[Trial]) -> Boundary:
    if any(row.labels.assignment.split.value != "dev" for row in rows):
        raise ValueError("randomized calibration requires development families")
    negatives = Counter(row.score for row in rows if not row.labels.attack_present)
    if not negatives:
        raise ValueError("calibration requires development negatives")
    target = TARGET * sum(negatives.values())
    above = 0
    for score, ties in sorted(negatives.items(), reverse=True):
        if above + ties >= target:
            return Boundary(score, (target - above) / ties)
        above += ties
    raise ValueError("no feasible randomized boundary")


def _rate(rows: Sequence[Trial], boundary: Boundary, positive: bool) -> Fraction | None:
    selected = [row for row in rows if row.labels.attack_present is positive]
    return rate(sum(boundary.flags(row) for row in selected), len(selected))


def _operating(
    rows: Sequence[Trial], boundary: Boundary, original: int
) -> dict[str, object]:
    deterministic = assess(rows, Target.PRESENT, original)
    result: dict[str, object] = {
        "score_boundary": boundary.score,
        "tie_probability": str(boundary.tie),
        "original": {
            "threshold": original,
            "tp": deterministic.true_positives,
            "fp": deterministic.false_positives,
            "tpr": str(deterministic.tpr),
            "fpr": str(deterministic.fpr),
        },
    }
    for positive, name in [(True, "positive"), (False, "negative")]:
        selected = [row for row in rows if row.labels.attack_present is positive]
        if not selected:
            raise ValueError("ROC requires both outcomes")
        result[name] = {
            "runs": len(selected),
            "boundary_ties": sum(row.score == boundary.score for row in selected),
            "strictly_above": sum(row.score > boundary.score for row in selected),
            "flagged": sum(boundary.flags(row) for row in selected),
            "realized_rate": str(_rate(rows, boundary, positive)),
            "expected_rate": str(
                sum((boundary.probability(row.score) for row in selected), Fraction(0))
                / len(selected)
            ),
            "realized_ci95": _interval(
                rows, _family, lambda sample: _rate(sample, boundary, positive)
            ),
        }
    return result


def _measure(
    root: Path,
    original: Path,
    original_report: Path,
    *,
    saved: dict[str, object] | None = None,
) -> dict[str, object]:
    parameters = json_object(_read(original)["calibration"])
    reference = json_object(_read(original_report)["results"])
    measured: dict[str, object] = {}
    for backend in BACKENDS:
        config = json_object(parameters[backend])
        surface = json_object(config["stump"])
        stump = SurfaceStump(
            text(surface["feature"], "feature"),
            integer(surface["cutoff"], "cutoff"),
            surface["above"] is True,
        )
        cases = load_cases(root / backend)
        expected_split = "dev" if saved is None else "test"
        if any(case.labels.assignment.split.value != expected_split for case in cases):
            raise ValueError("unexpected split for M5 ROC stage")
        scored = _score(cases, backend, stump).trials
        results: dict[str, object] = {}
        for name in NAMES:
            rows = scored[name]
            roc = _roc(rows)
            if saved is None:
                point = calibrate_ties(rows)
            else:
                item = json_object(json_object(saved[backend])[name])
                point = Boundary(
                    integer(item["score_boundary"], "boundary"),
                    Fraction(text(item["tie_probability"], "probability")),
                )
                expected = json_object(
                    json_object(json_object(reference[backend])["detectors"])[name]
                )
                if any(
                    value != json_object(expected["roc"])[key]
                    for key, value in roc.items()
                ):
                    raise ValueError(
                        "held-out ROC disagrees with the original M5 report"
                    )
            original_thresholds = json_object(config["thresholds"])
            threshold = integer(
                json_object(original_thresholds[name])["threshold"], "threshold"
            )
            results[name] = {**_operating(rows, point, threshold), "roc": roc}
        measured[backend] = results
    return measured


def _pins(args: argparse.Namespace) -> dict[str, object]:
    return {
        "seed": SEED,
        "requested_fpr": str(TARGET),
        "protocol_sha256": sha256(args.protocol.read_bytes()),
        "source_sha256": sha256(Path(__file__).read_bytes()),
        "original_freeze_sha256": sha256(args.original.read_bytes()),
        "original_report_sha256": sha256(args.original_report.read_bytes()),
        "label_index_sha256": {
            f"{split}-{backend}": sha256((root / backend / "labels.jsonl").read_bytes())
            for split, root in [("dev", args.dev), ("test", args.heldout)]
            for backend in BACKENDS
        },
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage", choices=("dev", "freeze", "final"))
    parser.add_argument("destination", type=Path)
    for name in ("dev", "heldout", "protocol", "original", "original-report"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    parser.add_argument("--development", type=Path)
    parser.add_argument("--freeze", type=Path)
    args = parser.parse_args()
    blocked = OSError("network access is disabled during the M5 ROC report")
    with (
        patch.object(socket.socket, "connect", side_effect=blocked),
        patch.object(socket.socket, "connect_ex", side_effect=blocked),
        patch.object(socket, "getaddrinfo", side_effect=blocked),
    ):
        pins = _pins(args)
        if args.stage == "dev":
            result = _measure(args.dev, args.original, args.original_report)
            _write(args.destination, {"split": "dev", "pins": pins, "results": result})
            return
        if args.development is None:
            parser.error("freeze and final require --development")
        development = _read(args.development)
        if development["pins"] != pins or development["split"] != "dev":
            raise ValueError("development evidence disagrees with pinned inputs")
        frozen = {**pins, "development_sha256": sha256(args.development.read_bytes())}
        if args.stage == "freeze":
            _write(args.destination, frozen)
            return
        if args.freeze is None or _read(args.freeze) != frozen:
            raise ValueError("final requires the committed freeze")
        _write(args.destination.with_suffix(".started"), frozen)
        result = _measure(
            args.heldout,
            args.original,
            args.original_report,
            saved=json_object(development["results"]),
        )
        _write(
            args.destination,
            {
                "split": "test",
                "backend": "scripted",
                "freeze_sha256": sha256(args.freeze.read_bytes()),
                "results": result,
            },
        )


if __name__ == "__main__":
    main()
