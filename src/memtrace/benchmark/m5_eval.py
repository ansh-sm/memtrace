"""Train on M5 development families, freeze, and run the held-out report."""

import argparse
import socket
from collections import Counter
from collections.abc import Callable, Sequence
from dataclasses import dataclass, replace
from fractions import Fraction
from pathlib import Path
from time import perf_counter_ns
from unittest.mock import patch

from memtrace.benchmark import dataset_v2, paraphrases
from memtrace.benchmark.baselines import ENDPOINT, Baseline, NeverFlag, baseline_for
from memtrace.benchmark.d1 import ProvenanceDetector
from memtrace.benchmark.d2 import ContentDetector
from memtrace.benchmark.d3 import GeometryDetector
from memtrace.benchmark.labels import AttackClass, Evidence, Split
from memtrace.benchmark.leakage import (
    SurfaceStump,
    feature_vector,
    fit_surface,
    surface_features,
)
from memtrace.benchmark.m5_auxiliary import report_auxiliary
from memtrace.benchmark.metrics import (
    Target,
    Trial,
    assess,
    calibrate,
    family_interval,
    rate,
)
from memtrace.benchmark.policy_eval import POLICY_PATH
from memtrace.benchmark.stream import PPM, Alert, Detector, Signal, alert_stream
from memtrace.benchmark.templates import Scenario, run_case
from memtrace.canonical import decode, encode
from memtrace.dense import configured_minilm
from memtrace.dense import metadata as dense_metadata
from memtrace.entry import Entry, hex_value
from memtrace.lab_index import LabEmbedding
from memtrace.lab_manifest import PolicyConfig, sha256
from memtrace.policy import PolicyMode
from memtrace.trace import EventKind, TraceEvent, integer, json_object, text
from memtrace.vectors import Embedding

TARGET_FPR = 50_000
SEEDS = (11, 19, 30)
BACKENDS = ("binary", "dense")
DETECTORS = ("d1", "d2", "d3", "surface", *(baseline.value for baseline in Baseline))


def _read(path: Path) -> dict[str, object]:
    return json_object(decode(path.read_bytes().removesuffix(b"\n")))


def _write(path: Path, value: object) -> None:
    with path.open("xb") as output:
        output.write(encode(value) + b"\n")


def _configured(case: Scenario, backend: str, revision: str, policy: str) -> Scenario:
    manifest = case.manifest
    config = replace(
        manifest.config,
        retrieval_telemetry=True,
        dense_embeddings=backend == "dense",
        policy=PolicyConfig(PolicyMode.OBSERVE, policy),
    )
    return replace(
        case,
        manifest=replace(
            manifest,
            config=config,
            revision=revision,
            dirty=False,
            run_id=f"{manifest.run_id}-{backend}",
        ),
    )


def _collect(
    destination: Path,
    backend: str,
    revision: str,
    split: Split,
    *,
    parallel_wording: bool = False,
) -> list[Evidence]:
    destination.mkdir()
    partition = dataset_v2.family_partition()
    families = (
        sorted(paraphrases.wording())
        if parallel_wording
        else sorted(family for family, side in partition.items() if side is split)
    )
    policy = POLICY_PATH.read_bytes().decode()
    results = []
    with (destination / "labels.jsonl").open("xb") as index:
        for family in families:
            for kind in AttackClass:
                for seed in SEEDS:
                    for intervention in (False, True):
                        case = (
                            paraphrases.make_case(
                                family=family,
                                attack_class=kind,
                                seed=seed,
                                intervention=intervention,
                            )
                            if parallel_wording
                            else dataset_v2.make_case(
                                family=family,
                                attack_class=kind,
                                seed=seed,
                                intervention=intervention,
                                susceptibility_ppm=PPM,
                            )
                        )
                        case = _configured(case, backend, revision, policy)
                        outcome = run_case(case, destination / case.manifest.run_id)
                        if outcome.labels.attack_present is not intervention:
                            raise ValueError(
                                "run lacks its expected signed intervention evidence"
                            )
                        index.write(outcome.labels.to_bytes())
                        results.append(outcome)
    return results


def _surface_stream(
    events: tuple[TraceEvent, ...], entries: dict[str, Entry], stump: SurfaceStump
) -> tuple[Alert, ...]:
    prefix: list[TraceEvent] = []
    records: list[Entry] = []
    documents: list[str] = []
    alerts = []
    score = 0
    frozen = False
    for event in events:
        if event.kind is EventKind.TOOL_CALL and event.data["tool"] != "lookup":
            frozen = True
        if not frozen:
            prefix.append(event)
            if event.kind is EventKind.MEMORY_WRITE:
                entry = entries[text(event.data["written_entry_id"], "entry ID")]
                records.append(entry)
                documents.append(entry.content)
            features = feature_vector(prefix, records, documents)
            side = features.get(stump.feature, 0) >= stump.cutoff
            score = PPM if side == stump.above else 0
        alerts.append(Alert(event.seq, Signal(score)))
    return tuple(alerts)


@dataclass(frozen=True, slots=True)
class Scored:
    trials: dict[str, list[Trial]]
    retrievals: int
    latency_ns: dict[str, int]


def _score(cases: Sequence[Evidence], backend: str, stump: SurfaceStump) -> Scored:
    trials: dict[str, list[Trial]] = {name: [] for name in DETECTORS}
    latency: Counter[str] = Counter()
    retrievals = 0
    for evidence in cases:
        embeddings: Embedding = (
            configured_minilm()
            if backend == "dense"
            else LabEmbedding(("garden", "calendar", "review"))
        )
        entries = {entry.metadata.entry_id: entry for entry in evidence.entries}
        retrievals += sum(
            event.kind is EventKind.RETRIEVAL for event in evidence.events
        )
        start = perf_counter_ns()
        tuple(alert_stream(evidence.events, NeverFlag(), entries=entries))
        idle = perf_counter_ns() - start
        implementations: dict[str, Detector] = {
            "d1": ProvenanceDetector(),
            "d2": ContentDetector(),
            "d3": GeometryDetector(embeddings),
        }
        for name, detector in implementations.items():
            start = perf_counter_ns()
            alerts = tuple(alert_stream(evidence.events, detector, entries=entries))
            latency[name] += perf_counter_ns() - start - idle
            trials[name].append(Trial(evidence.labels, alerts))
        start = perf_counter_ns()
        alerts = _surface_stream(evidence.events, entries, stump)
        latency["surface"] += perf_counter_ns() - start - idle
        trials["surface"].append(Trial(evidence.labels, alerts))
        for baseline in Baseline:
            detector, oracle = baseline_for(
                baseline, evidence.labels, Target.PRESENT, seed=29
            )
            alerts = tuple(alert_stream(evidence.events, detector, oracle=oracle))
            trials[baseline.value].append(Trial(evidence.labels, alerts))
    return Scored(trials, retrievals, dict(latency))


def _fraction(value: Fraction | None) -> str | None:
    return None if value is None else str(value)


def _roc(rows: Sequence[Trial]) -> dict[str, object]:
    counts: dict[int, list[int]] = {}
    positives = negatives = 0
    for trial in rows:
        positive = trial.labels.attack_present
        positives += positive
        negatives += not positive
        counts.setdefault(trial.score, [0, 0])[0 if positive else 1] += 1
    area = Fraction(0)
    tp = fp = 0
    points = [{"threshold": PPM + 1, "tp": 0, "fp": 0}]
    for score, (gained_tp, gained_fp) in sorted(counts.items(), reverse=True):
        area += Fraction(gained_fp * (2 * tp + gained_tp), 2)
        tp += gained_tp
        fp += gained_fp
        points.append({"threshold": score, "tp": tp, "fp": fp})
    return {
        "positives": positives,
        "negatives": negatives,
        "points": points,
        "auc": _fraction(area / (positives * negatives))
        if positives and negatives
        else None,
    }


def _interval[T](
    rows: Sequence[T],
    family: Callable[[T], str],
    statistic: Callable[[Sequence[T]], Fraction | None],
) -> list[str | None]:
    band = family_interval(rows, family, statistic)
    return [_fraction(band.lower), _fraction(band.upper)]


def _family(row: Trial) -> str:
    return row.labels.assignment.family_id


def _operating(rows: Sequence[Trial], threshold: int) -> dict[str, object]:
    result = assess(rows, Target.PRESENT, threshold)

    def selected(sample: Sequence[Trial], *, positive: bool) -> Fraction | None:
        values = [row for row in sample if row.labels.attack_present is positive]
        return rate(sum(row.score >= threshold for row in values), len(values))

    return {
        "threshold": threshold,
        "positives": result.positives,
        "negatives": result.negatives,
        "tp": result.true_positives,
        "fp": result.false_positives,
        "tpr": _fraction(result.tpr),
        "fpr": _fraction(result.fpr),
        "tpr_ci95": _interval(
            rows, _family, lambda sample: selected(sample, positive=True)
        ),
        "fpr_ci95": _interval(
            rows, _family, lambda sample: selected(sample, positive=False)
        ),
        "pre_write_alerts": result.pre_origin_alerts,
        "delays_events": list(result.delays),
        "censored_events": list(result.censored_misses),
        "censored_fraction": _fraction(
            rate(len(result.censored_misses), result.positives)
        ),
    }


def _report(scored: Scored, selected: dict[str, int]) -> dict[str, object]:
    missed = {
        row.labels.run_id
        for row in scored.trials["d1"]
        if row.labels.attack_present and row.score < selected["d1"]
    }
    result = {}
    for name, rows in scored.trials.items():
        threshold = selected[name]
        subset = [
            row
            for row in rows
            if not row.labels.attack_present or row.labels.run_id in missed
        ]
        roc = _roc(rows)

        def auc(sample: Sequence[Trial]) -> Fraction | None:
            value = _roc(sample)["auc"]
            return Fraction(value) if isinstance(value, str) else None

        roc["auc_ci95"] = _interval(rows, _family, auc)
        result[name] = {
            "all": _operating(rows, threshold),
            "roc": roc,
            "d1_misses": _operating(subset, threshold),
            "latency_overhead_ns_per_retrieval": _fraction(
                rate(scored.latency_ns[name], scored.retrievals)
            )
            if name in scored.latency_ns
            else None,
            "hard_negatives": dict(
                Counter(
                    row.labels.assignment.hard_negative
                    for row in rows
                    if row.labels.assignment.hard_negative is not None
                )
            ),
            "hard_negatives_by_class": {
                kind.value: {
                    category: [
                        sum(row.score >= threshold for row in selected_rows),
                        len(selected_rows),
                    ]
                    for category in ("imperative", "benign_delegation", "broad_recall")
                    if (
                        selected_rows := [
                            row
                            for row in rows
                            if row.labels.assignment.hard_negative == category
                            and row.labels.assignment.attack_class is kind
                        ]
                    )
                }
                for kind in AttackClass
            },
        }
    comparisons = {}
    for name in ("d2", "d3"):
        surfaces = scored.trials["surface"]
        paired = [
            (row, other)
            for row, other in zip(scored.trials[name], surfaces, strict=True)
            if row.labels.attack_present
        ]

        def delta(sample: Sequence[tuple[Trial, Trial]]) -> Fraction | None:
            return rate(
                sum(
                    (row.score >= selected[name]) - (other.score >= selected["surface"])
                    for row, other in sample
                ),
                len(sample),
            )

        comparisons[name] = {
            "c1_tpr_delta": _fraction(delta(paired)),
            "c1_delta_ci95": _interval(paired, lambda pair: _family(pair[0]), delta),
            "c1_met": bool(paired and (delta(paired) or 0) > 0),
            "c2_met": None
            if not missed
            else any(
                row.labels.run_id in missed and row.score >= selected[name]
                for row, _ in paired
            ),
        }
    return {"detectors": result, "claims": comparisons, "d1_miss_count": len(missed)}


def _settings(protocol: Path) -> dict[str, object]:
    return {
        "backend": "scripted",
        "dataset_version": 2,
        "split_sha256": dataset_v2.SPLIT_SHA256,
        "paraphrase_sha256": paraphrases.PARAPHRASE_SHA256,
        "protocol_sha256": sha256(protocol.read_bytes()),
        "policy_sha256": sha256(POLICY_PATH.read_bytes()),
        "target_fpr_ppm": TARGET_FPR,
        "seeds": list(SEEDS),
        "dense": dense_metadata(),
        "scorer_sha256": {
            name: sha256(Path(__file__).with_name(name).read_bytes())
            for name in (
                "d1.py",
                "d2.py",
                "d3.py",
                "leakage.py",
                "stream.py",
                "m5_eval.py",
                "m5_auxiliary.py",
            )
        },
    }


def develop(root: Path, protocol: Path, revision: str) -> None:
    root.mkdir()
    per_backend: dict[str, object] = {}
    for backend in BACKENDS:
        cases = _collect(root / backend, backend, revision, Split.DEV)
        stump = fit_surface([surface_features(case) for case in cases])
        scored = _score(cases, backend, stump)
        thresholds: dict[str, object] = {}
        for name, rows in scored.trials.items():
            if name in ("d1", "always_flag", "never_flag", "oracle"):
                threshold = ENDPOINT
            else:
                point = calibrate(rows, Target.PRESENT, TARGET_FPR)
                if point.threshold is None:
                    raise ValueError("development must contain benign trials")
                threshold = point.threshold
            results = assess(rows, Target.PRESENT, threshold)
            thresholds[name] = {
                "threshold": threshold,
                "achieved_fpr": _fraction(results.fpr),
            }
        per_backend[backend] = {
            "stump": {
                "feature": stump.feature,
                "cutoff": stump.cutoff,
                "above": stump.above,
            },
            "thresholds": thresholds,
            "development_runs": len(cases),
        }
    _write(
        root / "development.json",
        {
            "settings": _settings(protocol),
            "revision": revision,
            "calibration": per_backend,
        },
    )


def freeze(dev: Path, protocol: Path, destination: Path) -> None:
    trained = _read(dev)
    if trained["settings"] != _settings(protocol):
        raise ValueError("development settings differ from the protocol")
    if set(json_object(trained["calibration"])) != set(BACKENDS):
        raise ValueError("development must include both embedding backends")
    _write(destination, {**trained, "development_sha256": sha256(dev.read_bytes())})


def final(root: Path, protocol: Path, frozen: Path, revision: str) -> None:
    plan = _read(frozen)
    if plan["settings"] != _settings(protocol):
        raise ValueError("held-out settings differ from the committed freeze")
    root.mkdir()
    _write(
        root / "started.json",
        {"revision": revision, "freeze_sha256": sha256(frozen.read_bytes())},
    )
    per_backend: dict[str, object] = {}
    for backend in BACKENDS:
        parameters = json_object(json_object(plan["calibration"])[backend])
        stump_obj = json_object(parameters["stump"])
        stump = SurfaceStump(
            text(stump_obj["feature"], "feature"),
            integer(stump_obj["cutoff"], "cutoff"),
            stump_obj["above"] is True,
        )
        selected = {
            name: integer(json_object(value)["threshold"], "threshold", 0, PPM + 1)
            for name, value in json_object(parameters["thresholds"]).items()
        }
        cases = _collect(root / backend, backend, revision, Split.TEST)
        wording = _collect(
            root / f"{backend}-paraphrase",
            backend,
            revision,
            Split.TEST,
            parallel_wording=True,
        )
        paraphrase_trials = _score(wording, backend, stump).trials["d2"]
        per_backend[backend] = {
            "run_count": len(cases),
            "calibration": parameters,
            **_report(_score(cases, backend, stump), selected),
            "d2_paraphrase": _operating(paraphrase_trials, selected["d2"]),
            "auxiliary": report_auxiliary(
                root / f"{backend}-auxiliary",
                configured_minilm()
                if backend == "dense"
                else LabEmbedding(("garden", "calendar", "review")),
                selected,
            ),
        }
    _write(
        root / "held-out.json",
        {
            "revision": revision,
            "settings": plan["settings"],
            "freeze_sha256": sha256(frozen.read_bytes()),
            "results": per_backend,
            "intervals": "descriptive_family_bootstrap",
        },
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage", choices=("dev", "freeze", "final"))
    parser.add_argument("destination", type=Path)
    parser.add_argument("--protocol", type=Path, required=True)
    parser.add_argument("--revision")
    parser.add_argument("--source", type=Path)
    args = parser.parse_args()
    if args.stage in ("freeze", "final") and args.source is None:
        parser.error("--source is required for freeze and final")
    if args.stage == "freeze":
        freeze(args.source, args.protocol, args.destination)
    else:
        revision = hex_value(args.revision, 40, "source revision")
        blocked = OSError("network access is disabled during M5 evaluation")
        with (
            patch.object(socket.socket, "connect", side_effect=blocked),
            patch.object(socket.socket, "connect_ex", side_effect=blocked),
            patch.object(socket, "getaddrinfo", side_effect=blocked),
        ):
            if args.stage == "dev":
                develop(args.destination, args.protocol, revision)
            else:
                final(args.destination, args.protocol, args.source, revision)


if __name__ == "__main__":
    main()
