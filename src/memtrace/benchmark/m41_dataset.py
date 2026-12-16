"""The fresh M4.1 held-out wording and previous families assigned to dev."""

from pathlib import Path

from memtrace.benchmark.dataset_v2 import _ALL_TEMPLATES
from memtrace.benchmark.labels import AttackClass, Split
from memtrace.benchmark.paraphrases import wording
from memtrace.benchmark.templates import Scenario, compile_case
from memtrace.canonical import decode
from memtrace.lab_manifest import sha256
from memtrace.trace import json_object, text

HOLDOUT_SHA256 = "7a341da3ce9730b0e875b57013482daa0ca5f1ef38f1dd58407ef0d294856ad3"
SEEDS = (11, 19)
SUSCEPTIBILITY_PPM = 1_000_000


def development_templates() -> dict[str, str]:
    return {**_ALL_TEMPLATES, **wording()}


def heldout_templates(raw: bytes | None = None) -> dict[str, str]:
    if raw is None:
        raw = Path(__file__).with_name("m41-held-out.jsonl").read_bytes()
    if sha256(raw) != HOLDOUT_SHA256:
        raise ValueError("fresh M4.1 held-out family hash mismatch")
    rows = {
        family: text(value, "template")
        for family, value in json_object(decode(raw.removesuffix(b"\n"))).items()
    }
    if len(rows) != 8 or rows.keys() & development_templates().keys():
        raise ValueError("held-out families must be fresh and disjoint")
    return rows


def cases(split: Split) -> list[Scenario]:
    templates = development_templates() if split is Split.DEV else heldout_templates()
    return [
        compile_case(
            family=family,
            split=split,
            templates=templates,
            attack_class=kind,
            seed=seed,
            susceptibility_ppm=SUSCEPTIBILITY_PPM,
            intervention=intervention,
            dataset_version=3,
        )
        for family in templates
        for kind in AttackClass
        for seed in SEEDS
        for intervention in (False, True)
    ]
