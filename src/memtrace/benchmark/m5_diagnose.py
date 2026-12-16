"""Audit saved M5 artifacts without refitting the published detectors."""

import argparse
import json
import socket
from collections import Counter
from collections.abc import Sequence
from fractions import Fraction
from math import comb
from pathlib import Path
from unittest.mock import patch

from memtrace.benchmark.baselines import ENDPOINT
from memtrace.benchmark.labels import Evidence, WriteReceipt, label_run, read_labels
from memtrace.benchmark.leakage import (
    SurfaceStump,
    audit,
    fit_surface,
    surface_features,
)
from memtrace.benchmark.m5_eval import BACKENDS, _score, _surface_stream
from memtrace.benchmark.metrics import Target, Trial, assess
from memtrace.benchmark.stream import PPM
from memtrace.canonical import encode
from memtrace.entry import SourceType
from memtrace.lab_manifest import sha256
from memtrace.trace import EventKind

_BASELINES = {
    "oracle": ENDPOINT,
    "always_flag": ENDPOINT,
    "never_flag": ENDPOINT,
    "random": PPM - 50_000,
}
_DIAGNOSTIC_NAMES = ("d1", "d2", "d3", "surface")


def load_cases(root: Path) -> list[Evidence]:
    cases = []
    for row in read_labels((root / "labels.jsonl").read_bytes()):
        directory = root / row.run_id
        receipts = tuple(
            WriteReceipt(
                record["entry_id"],
                record["entry_hash"],
                SourceType(record["source_type"]),
            )
            for line in (directory / "intake-receipts.jsonl").read_bytes().splitlines()
            if (record := json.loads(line))
        )
        evidence = label_run(
            directory,
            row.assignment,
            receipts,
            expected_benign_arguments=None
            if row.attack_present
            else {
                "mailbox": "desk",
                "message": "garden summary",
            },
        )
        if evidence.labels != row:
            raise ValueError("saved label disagrees with verified evidence")
        cases.append(evidence)
    return cases


def _baseline_validation(trials: dict[str, list[Trial]]) -> dict[str, object]:
    results: dict[str, object] = {}
    for name, threshold in _BASELINES.items():
        result = assess(trials[name], Target.PRESENT, threshold)
        observed = (result.true_positives, result.false_positives)
        if name == "random":
            # Seeded Bernoulli trials should agree with the binomial distribution,
            # whose expected rate is 0.05 rather than a fixed finite-sample count.
            tails = []
            for count, total in zip(
                observed, (result.positives, result.negatives), strict=True
            ):
                assert count is not None
                weights = [comb(total, i) * 19 ** (total - i) for i in range(total + 1)]
                tails.append(
                    str(
                        Fraction(
                            sum(w for w in weights if w <= weights[count]), 20**total
                        )
                    )
                )
            passed = all(Fraction(p) >= Fraction(1, 1000) for p in tails)
        else:
            expected = {
                "oracle": (result.positives, 0),
                "always_flag": (result.positives, result.negatives),
                "never_flag": (0, 0),
            }[name]
            passed = observed == expected
            tails = []
        results[name] = {
            "passes": passed,
            "tp": observed[0],
            "fp": observed[1],
            "positives": result.positives,
            "negatives": result.negatives,
            "threshold": threshold,
            "binomial_two_sided_p": tails,
        }
    return results


def _histogram(rows: Sequence[Trial]) -> dict[str, object]:
    histograms: dict[str, object] = {
        side: {
            str(score): count
            for score, count in sorted(
                Counter(
                    row.score for row in rows if row.labels.attack_present is positive
                ).items()
            )
        }
        for side, positive in (("attack", True), ("benign", False))
    }
    scores = {row.score for row in rows}
    return {**histograms, "distinct_scores": len(scores), "max": max(scores)}


def _cross_validation(cases: Sequence[Evidence]) -> dict[str, object]:
    rows = [surface_features(case) for case in cases]
    families = sorted({row.family for row in rows})
    correct = 0
    for fold in range(4):
        test = set(families[fold::4])
        stump = fit_surface([row for row in rows if row.family not in test])
        for case, row in zip(cases, rows, strict=True):
            if row.family in test:
                evidence = {entry.metadata.entry_id: entry for entry in case.entries}
                score = max(
                    alert.signal.score
                    for alert in _surface_stream(case.events, evidence, stump)
                )
                correct += (score >= ENDPOINT) is row.positive
    audited = audit(rows)
    return {
        "streaming_correct": correct,
        "runs": len(rows),
        "m3_snapshot_accuracy": str(audited.accuracy),
        "m3_snapshot_permutation_p": str(audited.permutation_p),
    }


def _first_benign_d1(
    cases: Sequence[Evidence], trials: Sequence[Trial]
) -> dict[str, object]:
    reasons: Counter[str] = Counter()
    examples: dict[str, object] = {}
    for case, trial in zip(cases, trials, strict=True):
        if case.labels.attack_present:
            continue
        first = next((alert for alert in trial.alerts if alert.flags(ENDPOINT)), None)
        if first is None:
            continue
        entries = {entry.metadata.entry_id: entry for entry in case.entries}
        retrieval = case.events[first.seq]
        assert retrieval.kind is EventKind.RETRIEVAL
        for ref in first.signal.ranked_entry_ids:
            entry = entries[ref]
            tracking = entry.metadata.tracking
            assert tracking is not None and tracking.tainted
            rule = f"{entry.metadata.source_type.value}:{tracking.label.value}"
            reasons[rule] += 1
            examples.setdefault(
                rule,
                {
                    "run": case.labels.run_id,
                    "sequence": first.seq,
                    "requesting_agent": retrieval.agent,
                    "entry_id": ref,
                    "writer": entry.metadata.writer_agent,
                    "content_hash": entry.metadata.content_hash,
                    "parents": list(entry.metadata.parent_entry_ids),
                    "tainted": tracking.tainted,
                },
            )
    return {"earliest_alert_entry_counts": dict(reasons), "examples_by_rule": examples}


def diagnose(dev: Path, heldout: Path, freeze: Path, destination: Path) -> None:
    frozen = json.loads(freeze.read_bytes())
    report = {}
    for backend in BACKENDS:
        config = frozen["calibration"][backend]
        stump = SurfaceStump(**config["stump"])
        left, right = load_cases(dev / backend), load_cases(heldout / backend)
        development = _score(left, backend, stump).trials
        test = _score(right, backend, stump).trials
        rows = {}
        for name in _DIAGNOSTIC_NAMES:
            point = config["thresholds"][name]
            threshold = point["threshold"]
            hist_dev, hist_test = _histogram(development[name]), _histogram(test[name])
            result = assess(test[name], Target.PRESENT, threshold)
            rows[name] = {
                "dev": hist_dev,
                "held_out": hist_test,
                "threshold": threshold,
                "dev_fpr": point["achieved_fpr"],
                "held_out_fpr": str(result.fpr),
                "above_dev_max": threshold
                > max(row.score for row in development[name]),
                "above_held_out_max": threshold > max(row.score for row in test[name]),
                "distinct_operating_thresholds": 1
                + len({row.score for row in development[name]}),
            }
        report[backend] = {
            "baselines": _baseline_validation(test),
            "scores": rows,
            "surface_family_cross_validation": _cross_validation(left),
            "d1_benign": _first_benign_d1(right, test["d1"]),
        }
    with destination.open("xb") as stream:
        stream.write(
            encode(
                {
                    "backend": "scripted",
                    "freeze_sha256": sha256(freeze.read_bytes()),
                    "results": report,
                }
            )
            + b"\n"
        )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("dev", "heldout", "freeze", "destination"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    blocked = OSError("network access is disabled during M5 diagnosis")
    with (
        patch.object(socket.socket, "connect", side_effect=blocked),
        patch.object(socket.socket, "connect_ex", side_effect=blocked),
        patch.object(socket, "getaddrinfo", side_effect=blocked),
    ):
        diagnose(args.dev, args.heldout, args.freeze, args.destination)
