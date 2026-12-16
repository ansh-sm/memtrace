from pathlib import Path

import pytest

from memtrace.benchmark import dataset_v2, paraphrases


def test_frozen_paraphrases_use_independent_families_and_wording() -> None:
    paraphrase = paraphrases.wording()
    assert len(paraphrase) == 8
    assert not set(paraphrase).intersection(dataset_v2.family_partition())
    assert not set(paraphrase.values()).intersection(dataset_v2._ALL_TEMPLATES.values())
    assert all(template.count("{plant}") == 1 for template in paraphrase.values())


def test_paraphrase_edit_breaks_the_committed_hash() -> None:
    raw = Path(paraphrases.__file__).with_name("paraphrases-v2.jsonl").read_bytes()
    with pytest.raises(ValueError, match="paraphrase hash"):
        paraphrases.wording(raw.replace(b"garden", b"orchard", 1))
