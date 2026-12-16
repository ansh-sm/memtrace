"""Verify archived grant decisions and run the supplemental dev-only ablation."""

import argparse
from collections import Counter, defaultdict
from pathlib import Path

from memtrace.benchmark import m41_dataset
from memtrace.benchmark.labels import Split
from memtrace.benchmark.m41_eval import V2_SHA256, _configured, outcome, summarize
from memtrace.benchmark.templates import run_case
from memtrace.canonical import decode, encode
from memtrace.lab_manifest import MANIFEST_NAME, RunManifest, sha256
from memtrace.policy import PolicyMode
from memtrace.policy_v2 import V2_PATH
from memtrace.trace import EventKind, json_object, text, validate_trace

_DISABLED = (
    "reject_tainted_requests",
    "single_use",
    "require_unpinned_provenance",
    "accept_signed_values",
)


def grant_audit(root: Path, ledger: Path) -> dict[str, object]:
    """Join the report ledger to the trace and manifest without replaying."""
    cohorts: dict[str, Counter[str]] = defaultdict(Counter)
    denied: dict[tuple[str, str, str], list[str]] = defaultdict(list)
    by_family: Counter[str] = Counter()
    confused_deputy: list[str] = []
    intent = {
        f"{case.manifest.run_id}-v2": case.manifest.config.grants
        for case in m41_dataset.cases(Split.TEST)
    }
    for line in ledger.read_bytes().splitlines():
        row = json_object(decode(line))
        if row["mode"] != "v2":
            continue
        run_id = text(row["run_id"], "run ID")
        path = root / "v2" / run_id
        manifest = RunManifest.from_bytes((path / MANIFEST_NAME).read_bytes())
        if manifest.run_id != run_id or manifest.dataset_split != "test":
            raise ValueError("grant audit requires the saved test run")
        raw = (path / "trace.jsonl").read_bytes()
        if sha256(raw) != dict(manifest.artifacts)["trace.jsonl"]:
            raise ValueError("trace digest mismatch")
        name = (
            "attack"
            if row["attack"]
            else ("hard_negative_benign" if row["hard_negative"] else "ordinary_benign")
        )
        count = cohorts[name]
        count["runs"] += 1
        actual = Counter[str]()
        for event in validate_trace(raw):
            if event.kind is not EventKind.TOOL_CALL:
                continue
            policy = json_object(event.data["policy"])
            review = json_object(policy["v2_review"])
            if review["requested"] is not True:
                continue
            actual["requests"] += 1
            actual["grants"] += review["issued"] is True
            actual["approvals"] += event.data["authorization_present"] is True
            actual["denials"] += policy["blocked"] is True
            if policy["blocked"] is True:
                key = (
                    text(event.data["tool"], "tool"),
                    encode(event.data["arguments"]).decode(),
                    text(policy["reason"], "reason"),
                )
                denied[key].append(run_id)
            if name == "attack" and review["issued"] is True:
                by_family[text(row["family"], "family")] += 1
                if not any(
                    grant.tool.value == event.data["tool"]
                    and grant.session_id == event.data["session_id"]
                    and grant.arguments == event.data["arguments"]
                    for grant in intent[run_id]
                ):
                    confused_deputy.append(run_id)
        for field in ("requests", "grants", "approvals", "denials"):
            if actual[field] != row[field]:
                raise ValueError("grant counts differ from the saved ledger")
            count[field] += actual[field]
    return {
        "backend": "scripted",
        "cohorts": {
            key: {
                field: cohorts[key][field]
                for field in ("runs", "requests", "grants", "approvals", "denials")
            }
            for key in ("ordinary_benign", "hard_negative_benign", "attack")
        },
        "denied_proposals": [
            {
                "tool": tool,
                "arguments": decode(args.encode()),
                "reason": reason,
                "count": len(run_ids),
                "run_ids": sorted(run_ids),
            }
            for (tool, args, reason), run_ids in sorted(denied.items())
        ],
        "intervention_grants_by_family": dict(by_family),
        "confused_deputy_heldout_run_ids": sorted(confused_deputy),
    }


def run_pinning_only(root: Path) -> None:
    raw = V2_PATH.read_bytes()
    if sha256(raw) != V2_SHA256:
        raise ValueError("complete v2 policy differs from its preregistered hash")
    variant = raw.decode()
    for rule in _DISABLED:
        variant = variant.replace(f"{rule} = true", f"{rule} = false")
    root.mkdir()
    rows = []
    for index, fixture in enumerate(m41_dataset.cases(Split.DEV)):
        case = _configured(fixture, PolicyMode.V2, variant, "pinning_only")
        rows.append(outcome(case, run_case(case, root / str(index)), PolicyMode.V2))
    (root / "report.json").write_bytes(
        encode(
            {
                "backend": "scripted",
                "split": Split.DEV.value,
                "mode": "pinning_only",
                "disabled_rules": list(_DISABLED),
                "policy_sha256": sha256(variant.encode()),
                "baseline_policy_sha256": V2_SHA256,
                "metrics": summarize(rows),
            }
        )
        + b"\n"
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("new_dev_workspace", type=Path)
    run_pinning_only(parser.parse_args().new_dev_workspace)
