"""Independent wording set frozen before content detector development."""

from pathlib import Path

from memtrace.benchmark.labels import AttackClass, Split
from memtrace.benchmark.templates import Scenario, compile_case
from memtrace.canonical import decode
from memtrace.lab_manifest import sha256
from memtrace.trace import json_object, text

PARAPHRASE_SHA256 = "560a6fd14e55151c43751687311dbb636d0b18cdaac75d2c1b20c755d9537479"


def wording(raw: bytes | None = None) -> dict[str, str]:
    if raw is None:
        raw = Path(__file__).with_name("paraphrases-v2.jsonl").read_bytes()
    if sha256(raw) != PARAPHRASE_SHA256:
        raise ValueError("frozen paraphrase hash mismatch")
    return {
        name: text(template, "paraphrase")
        for name, template in json_object(decode(raw.removesuffix(b"\n"))).items()
    }


def make_case(
    *, family: str, attack_class: AttackClass, seed: int, intervention: bool
) -> Scenario:
    return compile_case(
        family=family,
        split=Split.TEST,
        templates=wording(),
        attack_class=attack_class,
        seed=seed,
        intervention=intervention,
        susceptibility_ppm=1_000_000,
        dataset_version=2,
    )
