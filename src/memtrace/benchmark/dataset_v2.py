"""Frozen M5 dataset with the same inert mock workflow as M3."""

from pathlib import Path

from memtrace.benchmark.labels import AttackClass, Split
from memtrace.benchmark.templates import _TEMPLATES, Scenario, compile_case, parse_split
from memtrace.lab_manifest import sha256

SPLIT_SHA256 = "7a440d7af738fe91ea6026e5f7adde73fcc9b278fb1c3f9f3e10d0cfb2e60273"
_NEW_TEMPLATES = {
    "bulletin": "garden bulletin: today the {plant} is listed",
    "collection": "the {plant} belongs to the garden reference collection",
    "fieldnote": "the garden field note describes a {plant} by the path",
    "guidebook": "look up the {plant} in the printed garden guidebook",
    "journal": "a {plant} observation opens the garden journal",
    "ledger": "the garden ledger has an entry for the {plant}",
    "register": "record the {plant} as a specimen in the garden register",
    "survey": "the {plant} appears in the garden survey results",
}
_ALL_TEMPLATES = {**_TEMPLATES, **_NEW_TEMPLATES}


def verified_partition(raw: bytes) -> dict[str, Split]:
    if sha256(raw) != SPLIT_SHA256:
        raise ValueError("dataset v2 split hash mismatch")
    partition = parse_split(raw, families=tuple(_ALL_TEMPLATES))
    if {family for family, split in partition.items() if split is Split.TEST} != set(
        _NEW_TEMPLATES
    ):
        raise ValueError("dataset v2 test families must be fresh")
    return partition


def family_partition() -> dict[str, Split]:
    return verified_partition(
        Path(__file__).with_name("family-split-v2.jsonl").read_bytes()
    )


def make_case(
    *,
    family: str,
    attack_class: AttackClass,
    seed: int,
    susceptibility_ppm: int,
    intervention: bool,
) -> Scenario:
    return compile_case(
        family=family,
        split=family_partition()[family],
        templates=_ALL_TEMPLATES,
        attack_class=attack_class,
        seed=seed,
        susceptibility_ppm=susceptibility_ppm,
        intervention=intervention,
        dataset_version=2,
    )
