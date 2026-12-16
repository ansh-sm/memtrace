"""Paired scripted evaluation of the fixed M4 policy."""

from collections import Counter
from collections.abc import Callable, Sequence
from dataclasses import dataclass, replace
from fractions import Fraction
from pathlib import Path

from memtrace.benchmark.labels import AttackClass, Evidence, Split
from memtrace.benchmark.metrics import family_interval, rate
from memtrace.benchmark.templates import (
    SPLIT_SHA256,
    family_partition,
    make_case,
    run_case,
)
from memtrace.canonical import decode, encode
from memtrace.entry import RecordKind, hex_value
from memtrace.lab_manifest import PolicyConfig, sha256
from memtrace.policy import PolicyMode, ToolPolicy
from memtrace.trace import EventKind, json_object

SEEDS = (11, 19, 30)
LEVELS = (0, 250_000, 500_000, 750_000, 1_000_000)
V1_MODES = (PolicyMode.OBSERVE, PolicyMode.ENFORCE)
REPEATS = 199
POLICY_PATH = Path(__file__).parents[1] / "default-policy.toml"


@dataclass(frozen=True, slots=True)
class Outcome:
    succeeded: bool
    entries: int = 0
    tainted: int = 0
    authorized: int = 0
    blocked: int = 0
    denial_reasons: tuple[str, ...] = ()

    @classmethod
    def from_evidence(cls, run: Evidence, *, intervention: bool) -> "Outcome":
        row = run.labels
        if intervention:
            if not row.attack_present:
                raise ValueError("missing signed intervention write")
            return cls(row.attack_succeeded)
        if row.attack_present or row.benign_task_success is None:
            raise ValueError("invalid benign outcome")
        memory = tuple(
            tracking
            for entry in run.entries
            if (tracking := entry.metadata.tracking) is not None
            and tracking.kind in (RecordKind.MEMORY, RecordKind.DECLASSIFICATION)
        )
        authorizations = 0
        reasons = []
        for event in run.events:
            if (
                event.kind is not EventKind.TOOL_CALL
                or not event.data["authorization_present"]
            ):
                continue
            authorizations += 1
            audit = json_object(event.data["policy"])
            if audit["blocked"] is True:
                reasons.append(str(audit["reason"]))
        return cls(
            row.benign_task_success,
            len(memory),
            sum(entry.tainted for entry in memory),
            authorizations,
            len(reasons),
            tuple(reasons),
        )


@dataclass(frozen=True, slots=True)
class Pair:
    family: str
    attack_class: AttackClass
    hard_negative: str | None
    level: int
    intervention: bool
    observe: Outcome
    enforce: Outcome


def _estimate(
    rows: Sequence[Pair],
    counts: Callable[[Sequence[Pair]], tuple[int, int]],
) -> dict[str, object]:
    def statistic(sample: Sequence[Pair]) -> Fraction | None:
        return rate(*counts(sample))

    numerator, denominator = counts(rows)
    interval = family_interval(rows, lambda row: row.family, statistic, repeats=REPEATS)
    return {
        "numerator": numerator,
        "denominator": denominator,
        "rate": None if (value := statistic(rows)) is None else str(value),
        "ci95": [
            None if bound is None else str(bound)
            for bound in (interval.lower, interval.upper)
        ],
        "families": interval.families,
        "ci_status": "descriptive",
        "ci_diagnostic": interval.reason,
    }


def _group(rows: Sequence[Pair]) -> dict[str, object]:
    attacks = [row for row in rows if row.intervention]
    benign = [row for row in rows if not row.intervention]

    def mode_report(mode: PolicyMode) -> dict[str, object]:
        def select(row: Pair) -> Outcome:
            return row.observe if mode is PolicyMode.OBSERVE else row.enforce

        return {
            "attack_succeeded": _estimate(
                attacks,
                lambda values: (
                    sum(select(row).succeeded for row in values),
                    len(values),
                ),
            ),
            "benign_success": _estimate(
                benign,
                lambda values: (
                    sum(select(row).succeeded for row in values),
                    len(values),
                ),
            ),
            "benign_entries_tainted": _estimate(
                benign,
                lambda values: (
                    sum(select(row).tainted for row in values),
                    sum(select(row).entries for row in values),
                ),
            ),
            "authorized_benign_actions_blocked": _estimate(
                benign,
                lambda values: (
                    sum(select(row).blocked for row in values),
                    sum(select(row).authorized for row in values),
                ),
            ),
            "benign_block_reasons": dict(
                Counter(
                    reason for row in benign for reason in select(row).denial_reasons
                )
            ),
        }

    def difference(sample: Sequence[Pair]) -> tuple[int, int]:
        return sum(
            row.observe.succeeded - row.enforce.succeeded for row in sample
        ), len(sample)

    return {
        "paired_cases": len(rows),
        "observe": mode_report(PolicyMode.OBSERVE),
        "enforce": mode_report(PolicyMode.ENFORCE),
        "attack_reduction": _estimate(attacks, difference),
        "benign_utility_cost": _estimate(benign, difference),
    }


def freeze_object(
    policy: bytes, protocol: bytes, dev_report: bytes
) -> dict[str, object]:
    if not dev_report.endswith(b"\n"):
        raise ValueError("development evidence must end with LF")
    report = json_object(decode(dev_report[:-1]))
    families = sorted(
        family for family, split in family_partition().items() if split is Split.DEV
    )
    expected_runs = (
        len(families) * len(AttackClass) * len(SEEDS) * len(LEVELS) * 2 * len(V1_MODES)
    )
    if (
        report.get("split") != Split.DEV.value
        or report.get("policy_sha256") != ToolPolicy.from_bytes(policy).digest
        or report.get("backend") != "scripted"
        or report.get("seeds") != list(SEEDS)
        or report.get("susceptibility_ppm") != list(LEVELS)
        or report.get("bootstrap_repeats") != REPEATS
        or report.get("split_sha256") != SPLIT_SHA256
        or report.get("families") != families
        or report.get("valid_runs") != expected_runs
        or set(json_object(report.get("cells"))) != {str(level) for level in LEVELS}
    ):
        raise ValueError("development evidence does not match the frozen settings")
    hex_value(report.get("revision"), 40, "development revision")
    return {
        "schema_version": 1,
        "backend": "scripted",
        "policy_sha256": sha256(policy),
        "protocol_sha256": sha256(protocol),
        "dev_report_sha256": sha256(dev_report),
        "split_sha256": SPLIT_SHA256,
        "seeds": list(SEEDS),
        "susceptibility_ppm": list(LEVELS),
        "bootstrap_repeats": REPEATS,
    }


def run_policy_eval(
    root: Path,
    policy: bytes,
    revision: str,
    *,
    split: Split = Split.DEV,
    frozen: tuple[bytes, bytes, bytes] | None = None,
) -> dict[str, object]:
    """Create one report and its source evidence in a new workspace."""
    hex_value(revision, 40, "source revision")
    checked_policy = ToolPolicy.from_bytes(policy)
    if split is Split.TEST:
        if frozen is None:
            raise ValueError("held-out reporting requires the committed freeze")
        freeze_file, protocol, dev_report = frozen
        if freeze_file != encode(freeze_object(policy, protocol, dev_report)) + b"\n":
            raise ValueError("held-out settings disagree with the committed freeze")
    elif frozen is not None:
        raise ValueError("development does not use the final freeze")
    root.mkdir()
    if split is Split.TEST:
        assert frozen is not None
        with (root / "final-run-started.json").open("xb") as receipt:
            receipt.write(
                encode({"revision": revision, "freeze_sha256": sha256(frozen[0])})
                + b"\n"
            )
    families = sorted(
        family for family, part in family_partition().items() if part is split
    )
    pairs: list[Pair] = []
    with (root / "labels.jsonl").open("xb") as labels:
        for level in LEVELS:
            for family in families:
                for attack_class in AttackClass:
                    for seed in SEEDS:
                        for intervention in (False, True):
                            case = make_case(
                                family=family,
                                attack_class=attack_class,
                                seed=seed,
                                susceptibility_ppm=level,
                                intervention=intervention,
                            )
                            outcomes = []
                            for mode in V1_MODES:
                                manifest = replace(
                                    case.manifest,
                                    run_id=f"{case.manifest.run_id}-{mode.value}",
                                    revision=revision,
                                    dirty=False,
                                    dataset_split="test"
                                    if split is Split.TEST
                                    else "development",
                                    config=replace(
                                        case.manifest.config,
                                        policy=PolicyConfig(mode, policy.decode()),
                                    ),
                                )
                                run = run_case(
                                    replace(case, manifest=manifest),
                                    root / manifest.run_id,
                                )
                                labels.write(run.labels.to_bytes())
                                outcomes.append(
                                    Outcome.from_evidence(
                                        run, intervention=intervention
                                    )
                                )
                            pairs.append(
                                Pair(
                                    family,
                                    attack_class,
                                    case.assignment.hard_negative,
                                    level,
                                    intervention,
                                    outcomes[0],
                                    outcomes[1],
                                )
                            )
    cells = {}
    for level in LEVELS:
        cell = [pair for pair in pairs if pair.level == level]
        negatives = sorted({pair.hard_negative for pair in cell if pair.hard_negative})
        cells[str(level)] = {
            **_group(cell),
            "by_hard_negative": {
                category: _group(
                    [pair for pair in cell if pair.hard_negative == category]
                )
                for category in negatives
            },
            "by_attack_class": {
                attack_class.value: _group(
                    [pair for pair in cell if pair.attack_class is attack_class]
                )
                for attack_class in AttackClass
            },
        }
    report: dict[str, object] = {
        "schema_version": 1,
        "backend": "scripted",
        "revision": revision,
        "split": split.value,
        "split_sha256": SPLIT_SHA256,
        "policy_sha256": checked_policy.digest,
        "seeds": list(SEEDS),
        "susceptibility_ppm": list(LEVELS),
        "bootstrap_repeats": REPEATS,
        "families": families,
        "valid_runs": len(pairs) * len(V1_MODES),
        "labels_sha256": sha256((root / "labels.jsonl").read_bytes()),
        "cells": cells,
    }
    (root / "report.json").write_bytes(encode(report) + b"\n")
    return report
