from pathlib import Path

import pytest

from memtrace.benchmark import m41_dataset
from memtrace.benchmark.labels import Split
from memtrace.lab_manifest import RunManifest


def test_fresh_transfer_partition_has_eight_disjoint_families() -> None:
    frozen = m41_dataset.heldout_templates()
    assert len(frozen) == 8
    assert not frozen.keys() & m41_dataset.development_templates().keys()
    assert {
        "folio",
        "bulletin",
        "walk-diary",
    } <= m41_dataset.development_templates().keys()
    cases = m41_dataset.cases(Split.TEST)
    assert len(cases) == 128
    manifest = RunManifest.from_bytes(cases[0].manifest.to_bytes())
    assert manifest.dataset_version == 3 and manifest.dataset_split == "test"


def test_mutated_heldout_wording_fails_the_freeze() -> None:
    path = Path(m41_dataset.__file__).with_name("m41-held-out.jsonl")
    with pytest.raises(ValueError, match="family hash"):
        m41_dataset.heldout_templates(path.read_bytes().replace(b"label", b"notice", 1))
