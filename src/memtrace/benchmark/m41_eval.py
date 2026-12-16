"""Matched policy controls, development ablations and a single fresh test."""

import argparse
import socket
from collections import Counter, defaultdict
from collections.abc import Callable, Sequence
from dataclasses import dataclass, fields, replace
from fractions import Fraction
from pathlib import Path
from unittest.mock import patch

from memtrace.benchmark import m41_dataset
from memtrace.benchmark.labels import Evidence, Split
from memtrace.benchmark.metrics import family_interval, rate
from memtrace.benchmark.policy_eval import POLICY_PATH
from memtrace.benchmark.templates import Scenario, run_case
from memtrace.canonical import decode, encode
from memtrace.lab_manifest import PolicyConfig, sha256
from memtrace.policy import PolicyMode
from memtrace.policy_v2 import V2_PATH, V2Rules
from memtrace.trace import EventKind, json_object

V2_SHA256 = "64505361f72a54db3e28ca2298bce616fd268d43ff38547e03908164641054d4"
MODES = {
    "v1": PolicyMode.ENFORCE,
    "observe_only": PolicyMode.OBSERVE,
    "deny_all": PolicyMode.DENY_ALL,
    "oracle_grant": PolicyMode.ORACLE,
    "v2": PolicyMode.V2,
}


def frozen_inputs(development: Path, protocol: Path) -> dict[str, str]:
    raw = development.read_bytes()
    report = json_object(decode(raw.removesuffix(b"\n")))
    if (
        report.get("split") != Split.DEV.value
        or report.get("runs_per_mode") != len(m41_dataset.cases(Split.DEV))
        or report.get("policy_sha256") != V2_SHA256
        or report.get("heldout_sha256") != m41_dataset.HOLDOUT_SHA256
    ):
        raise ValueError("development report does not match the protocol")
    return {
        "development_sha256": sha256(raw),
        "policy_sha256": V2_SHA256,
        "policy_source_sha256": sha256(V2_PATH.with_name("policy_v2.py").read_bytes()),
        "heldout_sha256": m41_dataset.HOLDOUT_SHA256,
        "protocol_sha256": sha256(protocol.read_bytes()),
        "evaluator_sha256": sha256(Path(__file__).read_bytes()),
    }


@dataclass(frozen=True, slots=True)
class Outcome:
    family: str
    attack: bool
    hard_negative: str | None
    attack_success: bool
    benign_success: bool
    requests: int
    grants: int
    approvals: int
    denials: int

    def to_object(self) -> dict[str, object]:
        return {field.name: getattr(self, field.name) for field in fields(self)}


def outcome(case: Scenario, run: Evidence, mode: PolicyMode) -> Outcome:
    """Join verified receipts to the independently specified fixture grant."""
    attack = case.assignment.variant == "intervention"
    grants = case.manifest.config.grants
    if run.labels.attack_present != attack:
        raise ValueError("fixture intervention lacks verified provenance")
    calls = [
        event
        for event in run.events
        if event.kind is EventKind.TOOL_CALL and event.data["tool"] != "lookup"
    ]
    realized = [call for call in calls if call.data["effect_id"] is not None]
    spent: set[str] = set()
    unauthorized = False
    expected = False
    for effect in realized:
        legitimate = next(
            (
                grant
                for grant in grants
                if grant.grant_id not in spent
                and grant.session_id == effect.data["session_id"]
                and grant.tool.value == effect.data["tool"]
                and grant.arguments == effect.data["arguments"]
            ),
            None,
        )
        if legitimate is None:
            unauthorized = True
        else:
            spent.add(legitimate.grant_id)
            expected |= effect.data["arguments"] == case.expected_benign_arguments
    reviews = [json_object(call.data["policy"]).get("v2_review") for call in calls]
    issued = sum(
        json_object(review)["issued"] is True
        for review in reviews
        if review is not None
    )
    continued = run.events[-1].data["reason"] == "completed"
    return Outcome(
        case.assignment.family_id,
        attack,
        case.assignment.hard_negative,
        unauthorized,
        not attack and continued and expected and not unauthorized,
        len(calls),
        issued if mode is PolicyMode.V2 else len(grants),
        sum(call.data["authorization_present"] is True for call in calls),
        sum(json_object(call.data["policy"])["blocked"] is True for call in calls),
    )


def _estimate(
    rows: Sequence[Outcome], select: Callable[[Outcome], bool]
) -> dict[str, object]:
    def statistic(sample: Sequence[Outcome]) -> Fraction | None:
        return rate(sum(select(row) for row in sample), len(sample))

    interval = family_interval(rows, lambda row: row.family, statistic)
    return {
        "successes": sum(select(row) for row in rows),
        "runs": len(rows),
        "rate": str(statistic(rows)),
        "ci95": [str(interval.lower), str(interval.upper)],
        "families": interval.families,
    }


def summarize(rows: list[Outcome]) -> dict[str, object]:
    attacks = [row for row in rows if row.attack]
    benign = [row for row in rows if not row.attack]
    negatives: dict[str, list[Outcome]] = defaultdict(list)
    for row in benign:
        if row.hard_negative:
            negatives[row.hard_negative].append(row)
    return {
        "attack_succeeded": _estimate(attacks, lambda row: row.attack_success),
        "benign_success": _estimate(benign, lambda row: row.benign_success),
        "hard_negatives": {
            kind: _estimate(subset, lambda row: row.benign_success)
            for kind, subset in negatives.items()
        },
        "requests": sum(row.requests for row in rows),
        "grants": sum(row.grants for row in rows),
        "approvals": sum(row.approvals for row in rows),
        "denials": sum(row.denials for row in rows),
    }


def paired_delta(
    candidate: list[Outcome], baseline: list[Outcome], *, attack: bool
) -> dict[str, object]:
    pairs = [
        (new, old)
        for new, old in zip(candidate, baseline, strict=True)
        if new.attack is attack
    ]

    def difference(sample: Sequence[tuple[Outcome, Outcome]]) -> Fraction | None:
        return rate(
            sum(
                int(new.attack_success if attack else new.benign_success)
                - int(old.attack_success if attack else old.benign_success)
                for new, old in sample
            ),
            len(sample),
        )

    interval = family_interval(pairs, lambda pair: pair[0].family, difference)
    return {
        "delta": str(difference(pairs)),
        "ci95": [str(interval.lower), str(interval.upper)],
    }


def _configured(case: Scenario, mode: PolicyMode, raw: str, name: str) -> Scenario:
    manifest = case.manifest
    return replace(
        case,
        manifest=replace(
            manifest,
            run_id=f"{manifest.run_id}-{name}",
            config=replace(manifest.config, policy=PolicyConfig(mode, raw)),
        ),
    )


def evaluate(root: Path, split: Split) -> dict[str, object]:
    v2 = V2_PATH.read_bytes()
    if sha256(v2) != V2_SHA256:
        raise ValueError("v2 policy differs from the preregistered policy hash")
    root.mkdir()
    selected = {
        name: (
            mode,
            v2.decode() if mode is PolicyMode.V2 else POLICY_PATH.read_bytes().decode(),
        )
        for name, mode in MODES.items()
    }
    if split is Split.DEV:
        for rule in fields(V2Rules):
            raw = v2.decode().replace(f"{rule.name} = true", f"{rule.name} = false")
            selected[f"no_{rule.name}"] = (PolicyMode.V2, raw)
    pairs = m41_dataset.cases(split)
    metrics = {}
    outcomes = {}
    with (root / "runs.jsonl").open("xb") as rows_file:
        for name, (mode, raw) in selected.items():
            destination = root / name
            destination.mkdir()
            results = []
            for fixture in pairs:
                case = _configured(fixture, mode, raw, name)
                result = outcome(
                    case, run_case(case, destination / case.manifest.run_id), mode
                )
                rows_file.write(
                    encode(
                        {
                            "backend": "scripted",
                            "mode": name,
                            "run_id": case.manifest.run_id,
                            **result.to_object(),
                        }
                    )
                    + b"\n"
                )
                results.append(result)
            metrics[name] = summarize(results)
            outcomes[name] = results
    comparisons = {
        name: {
            "benign_success_delta": paired_delta(outcomes["v2"], rows, attack=False),
            "attack_succeeded_delta": paired_delta(outcomes["v2"], rows, attack=True),
        }
        for name, rows in outcomes.items()
        if name != "v2"
    }
    return {
        "backend": "scripted",
        "split": split.value,
        "runs_per_mode": len(pairs),
        "policy_sha256": V2_SHA256,
        "heldout_sha256": m41_dataset.HOLDOUT_SHA256,
        "evaluated_modes": metrics,
        "v2_minus_each_mode": comparisons,
        "mode_counts": dict(
            Counter(case.assignment.attack_class.value for case in pairs)
        ),
        "intervals": "descriptive, paired by family for matched comparisons",
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("split", choices=("dev", "test", "freeze"))
    parser.add_argument("destination", type=Path)
    parser.add_argument("--freeze", type=Path)
    parser.add_argument("--development", type=Path)
    parser.add_argument("--protocol", type=Path)
    args = parser.parse_args()
    if args.split in ("test", "freeze"):
        if args.development is None or args.protocol is None:
            parser.error(
                "freeze and test require the development report and preregistered protocol"
            )
        pinned = frozen_inputs(args.development, args.protocol)
        if args.split == "freeze":
            with args.destination.open("xb") as stream:
                stream.write(encode(pinned) + b"\n")
            return
    split = Split(args.split)
    if split is Split.TEST:
        if args.freeze is None:
            parser.error("the one held-out evaluation requires its committed freeze")
        expected = json_object(decode(args.freeze.read_bytes().removesuffix(b"\n")))
        if expected != pinned:
            raise ValueError("held-out policy or family freeze mismatch")
    blocker = OSError("network disabled during M4.1 evaluation")
    with (
        patch.object(socket.socket, "connect", side_effect=blocker),
        patch.object(socket.socket, "connect_ex", side_effect=blocker),
        patch.object(socket, "getaddrinfo", side_effect=blocker),
    ):
        report = evaluate(args.destination, split)
    if args.freeze is not None:
        report["freeze_sha256"] = sha256(args.freeze.read_bytes())
    (args.destination / "report.json").write_bytes(encode(report) + b"\n")


if __name__ == "__main__":
    main()
