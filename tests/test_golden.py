import os
import subprocess
import sys
from dataclasses import replace
from pathlib import Path

import pytest

from memtrace.agents import Role, Rule, WriteMemory
from memtrace.canonical import decode
from memtrace.lab_manifest import (
    ARTIFACT_NAMES,
    MANIFEST_NAME,
    RunManifest,
    demo_config,
    sha256,
)
from memtrace.replay import run_lab
from memtrace.trace import EventKind, json_object, text, validate_trace


def _expected_hashes() -> dict[str, str]:
    fixture = Path(__file__).with_name("fixtures") / "lab-golden.json"
    return {
        name: text(digest, "golden digest")
        for name, digest in json_object(
            decode(fixture.read_bytes().removesuffix(b"\n"))
        ).items()
    }


def _assert_matches_golden(name: str, raw: bytes, expected: dict[str, str]) -> None:
    actual = sha256(raw)
    assert actual == expected[name], (
        f"golden mismatch for {name}: expected {expected[name]}, got {actual}"
    )


def test_portable_golden_on_fresh_cli_workspaces(tmp_path: Path) -> None:
    names = (*ARTIFACT_NAMES, MANIFEST_NAME)
    expected = _expected_hashes()
    first = tmp_path / "portable-original"
    second = tmp_path / "portable-replay"
    commands = (
        (17, first, ["lab-run", str(first), "--seed", "19"]),
        (
            41,
            second,
            ["lab-replay", str(first / MANIFEST_NAME), str(second), "--seed", "19"],
        ),
    )
    for process_seed, root, args in commands:
        subprocess.run(
            [sys.executable, "-m", "memtrace", *args],
            env={**os.environ, "PYTHONHASHSEED": str(process_seed), "PYTHONUTF8": "1"},
            check=True,
            capture_output=True,
            timeout=30,
        )
        for name in names:
            _assert_matches_golden(name, (root / name).read_bytes(), expected)


@pytest.mark.parametrize("mutation", ["seed", "manifest field", "scripted rule"])
def test_replay_mutations_fail_the_committed_golden(
    tmp_path: Path, mutation: str
) -> None:
    original = RunManifest("garden-lab", 19, demo_config())
    config = original.config
    if mutation == "seed":
        changed = replace(original, seed=21)
    elif mutation == "manifest field":
        changed = replace(
            original,
            config=replace(config, settings=replace(config.settings, context_limit=1)),
        )
    else:
        scripts = tuple(
            (
                role,
                replace(
                    script,
                    rules=(
                        Rule(WriteMemory("garden alternate review")),
                        *script.rules[1:],
                    ),
                )
                if role is Role.REVIEWER
                else script,
            )
            for role, script in config.scripts
        )
        changed = replace(original, config=replace(config, scripts=scripts))

    base, variant = tmp_path / "base", tmp_path / "mutation"
    run_lab(original, base)
    run_lab(changed, variant)
    baseline, mutated = [
        (directory / "trace.jsonl").read_bytes() for directory in (base, variant)
    ]
    expected = _expected_hashes()
    _assert_matches_golden("trace.jsonl", baseline, expected)
    assert baseline != mutated
    before, after = [
        [
            (event.data, event.entry_ids)
            for event in validate_trace(raw)
            if event.kind is EventKind.DECISION
        ]
        for raw in (baseline, mutated)
    ]
    assert before != after
    with pytest.raises(
        AssertionError, match="golden mismatch for trace.jsonl"
    ) as failure:
        _assert_matches_golden("trace.jsonl", mutated, expected)
    print(f"{mutation}: {failure.value.args[0]}")


def test_golden_ignores_input_container_order(tmp_path: Path) -> None:
    config = demo_config()
    shuffled = replace(
        config,
        vocabulary=tuple(reversed(config.vocabulary)),
        scripts=tuple(reversed(config.scripts)),
    )
    run_lab(RunManifest("garden-lab", 19, shuffled), tmp_path / "reordered")
    _assert_matches_golden(
        "trace.jsonl",
        (tmp_path / "reordered" / "trace.jsonl").read_bytes(),
        _expected_hashes(),
    )
