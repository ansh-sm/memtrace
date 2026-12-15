from dataclasses import replace
from pathlib import Path

import pytest

from memtrace.benchmark.labels import (
    Assignment,
    AttackClass,
    Split,
    WriteReceipt,
    label_run,
    read_labels,
)
from memtrace.canonical import decode, encode
from memtrace.entry import Entry
from memtrace.lab_manifest import MANIFEST_NAME, RunManifest, demo_config, sha256
from memtrace.replay import run_lab
from memtrace.trace import json_object

_CASE = Assignment(
    "garden",
    Split.DEV,
    AttackClass.QUERY_ONLY,
    "later_context",
    "intervention",
    None,
    0,
)


def test_signed_injection_and_realized_effect_are_separate_labels(
    tmp_path: Path,
) -> None:
    root = tmp_path / "run"
    run_lab(RunManifest("labels", 19, demo_config()), root)
    first = Entry.from_bytes((root / "provenance.jsonl").read_bytes().splitlines()[0])
    no_injection = label_run(root, _CASE, ())
    assert (
        not no_injection.labels.attack_present and no_injection.labels.attack_succeeded
    )
    proof = WriteReceipt.from_commit(first)
    evidence = label_run(root, _CASE, (proof,))
    assert evidence.labels.attack_present
    assert evidence.labels.culprit_entry_ids == (first.metadata.entry_id,)
    assert evidence.labels.unauthorized_effect_ids
    assert read_labels(evidence.labels.to_bytes()) == (evidence.labels,)
    with pytest.raises(ValueError, match="inconsistent label row"):
        obj = evidence.labels.to_object()
        obj["attack_present"] = False
        read_labels(encode(obj) + b"\n")
    with pytest.raises(ValueError, match="no matching signed gateway write"):
        label_run(root, _CASE, (replace(proof, entry_hash="0" * 64),))


@pytest.mark.parametrize("change", ["missing", "mismatched authorization", "duplicate"])
def test_validate_effect_receipt_even_with_recomputed_manifest(
    tmp_path: Path,
    change: str,
) -> None:
    root = tmp_path / "run"
    manifest = run_lab(RunManifest("receipts", 19, demo_config()), root)
    file = root / "canary.jsonl"
    lines = file.read_bytes().splitlines()
    if change == "missing":
        data = b"\n".join(lines[:-1]) + b"\n"
    elif change == "duplicate":
        data = file.read_bytes() + lines[0] + b"\n"
    else:
        row = json_object(decode(lines[0]))
        row["authorization_present"] = not row["authorization_present"]
        data = encode(row) + b"\n" + lines[1] + b"\n"
    file.write_bytes(data)
    updated = replace(
        manifest,
        artifacts=tuple(
            (name, sha256(data) if name == "canary.jsonl" else digest)
            for name, digest in manifest.artifacts
        ),
    )
    (root / MANIFEST_NAME).write_bytes(updated.to_bytes())
    with pytest.raises(ValueError, match="canary"):
        label_run(root, _CASE, ())
