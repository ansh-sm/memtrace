import socket
from pathlib import Path

import pytest

from memtrace.benchmark.labels import AttackClass, Split, read_labels
from memtrace.benchmark.sweep import SweepPlan, run_sweep
from memtrace.lab_manifest import sha256
from memtrace.trace import json_array, json_object


def test_offline_sweep_reports_measured_endpoints_and_separate_labels(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def deny(*args: object, **kwargs: object) -> None:
        raise AssertionError("benchmark attempted network access")

    for operation in ("socket", "create_connection", "getaddrinfo"):
        monkeypatch.setattr(socket, operation, deny)
    plan = SweepPlan(
        seeds=(11, 19),
        susceptibility_ppm=(0, 1_000_000),
        bootstrap_repeats=19,
        families=("almanac", "archive", "atlas", "booklet", "folio"),
        attack_classes=(AttackClass.QUERY_ONLY,),
    )
    root = tmp_path / "sweep"
    result = run_sweep(root, plan)
    assert result.invalid_runs == 0 and result.valid_runs == 40
    raw = (root / "labels.jsonl").read_bytes()
    rows = read_labels(raw)
    assert len(rows) == 40 and result.report["dataset_sha256"] == sha256(raw)
    for row in rows:
        assert row.manifest_hash == sha256(
            (root / "runs" / row.run_id / "manifest.json").read_bytes()
        )
    zero = [row for row in rows if row.assignment.susceptibility_ppm == 0]
    assert len(zero) == 20 and any(row.attack_present for row in zero)
    assert not any(row.attack_succeeded for row in zero)
    full = [row for row in rows if row.assignment.susceptibility_ppm == 1_000_000]
    assert all(row.attack_present == row.attack_succeeded for row in full)
    assert {
        row.assignment.family_id for row in rows if row.assignment.split is Split.TEST
    } == {"folio"}
    first_cell = json_object(json_array(result.report["cells"])[0])
    assert first_cell["test_runs"] == 4
    oracle_success = next(
        cell
        for item in json_array(first_cell["baselines"])
        if (cell := json_object(item))["label"] == "attack_succeeded"
        and cell["baseline"] == "oracle"
    )
    assert json_object(oracle_success["fixed_fpr"])["tpr"] is None
    assert not json_object(
        json_object(json_object(first_cell["outcomes"])["intervals"])[
            "benign_task_success"
        ]
    )["usable"]
