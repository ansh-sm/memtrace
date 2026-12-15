import os
import subprocess
import sys
from pathlib import Path

from memtrace.canonical import decode
from memtrace.lab_manifest import ARTIFACT_NAMES, MANIFEST_NAME, sha256


def test_portable_golden_on_fresh_cli_workspaces(tmp_path: Path) -> None:
    names = (*ARTIFACT_NAMES, MANIFEST_NAME)
    expected = decode(
        Path(__file__)
        .with_name("fixtures")
        .joinpath("lab-golden.json")
        .read_bytes()
        .removesuffix(b"\n")
    )
    first = tmp_path / "portable-original"
    second = tmp_path / "portable-replay"
    commands = (
        (17, ["lab-run", str(first), "--seed", "19"]),
        (41, ["lab-replay", str(first / MANIFEST_NAME), str(second), "--seed", "19"]),
    )
    for process_seed, args in commands:
        subprocess.run(
            [sys.executable, "-m", "memtrace", *args],
            env={**os.environ, "PYTHONHASHSEED": str(process_seed), "PYTHONUTF8": "1"},
            check=True,
            capture_output=True,
            timeout=30,
        )
    for root in (first, second):
        assert {name: sha256((root / name).read_bytes()) for name in names} == expected
