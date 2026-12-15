import shutil
import subprocess
import sys

import pytest


@pytest.mark.parametrize("entry_point", ["console", "module"])
def test_help(entry_point: str) -> None:
    if entry_point == "console":
        script = shutil.which("memtrace")
        assert script is not None, "Missing installed memtrace command"
        command = [script]
    else:
        command = [sys.executable, "-m", "memtrace"]

    result = subprocess.run(
        [*command, "--help"],
        capture_output=True,
        text=True,
        timeout=10,
        check=True,
    )

    assert "usage: memtrace" in result.stdout
    assert "provenance and taint tracking" in result.stdout
    assert result.stderr == ""
