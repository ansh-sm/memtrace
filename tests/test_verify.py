import subprocess
import sys
from dataclasses import replace
from pathlib import Path

import pytest

from memtrace.checkpoints import issue_checkpoint
from memtrace.entry import Entry, EntryMetadata, SourceType, content_digest
from memtrace.log import LogError, ProvenanceLog
from memtrace.signing import GatewayKey, PublicVerifier
from memtrace.verify import verify_log


@pytest.fixture(scope="module")
def key(tmp_path_factory: pytest.TempPathFactory) -> GatewayKey:
    return GatewayKey.generate(
        tmp_path_factory.mktemp("verify") / "private" / "gateway.key"
    )


def _entry(
    key: GatewayKey,
    name: str,
    head: str | None,
    parents: tuple[str, ...] = (),
) -> Entry:
    meta = EntryMetadata(
        "lab",
        name,
        content_digest(name),
        "agent",
        "session",
        SourceType.USER,
        parents,
        "2026-12-15T00:00:00.000000Z",
        head,
    )
    digest = meta.digest()
    return Entry(meta, name, digest, key.sign(digest))


@pytest.fixture
def log_files(tmp_path: Path, key: GatewayKey) -> tuple[Path, Path, tuple[Entry, ...]]:
    data = tmp_path / "data"
    data.mkdir()
    log_path = data / "entries.jsonl"
    anchors = tmp_path / "operator"
    anchors.mkdir()
    with ProvenanceLog(
        log_path, "lab", PublicVerifier(key.public_hex).check_entry
    ) as log:
        log.append(_entry(key, "first", log.head))
        log.append(_entry(key, "second", log.head, ("first",)))
        log.append(_entry(key, "third", log.head, ("second",)))
        entries = log.entries
        issue_checkpoint(log_path, anchors, "lab", entries, key)
    return log_path, anchors, entries


def _write(path: Path, entries: tuple[Entry, ...]) -> None:
    path.write_bytes(b"".join(entry.to_bytes() + b"\n" for entry in entries))


@pytest.mark.parametrize(
    ("change", "failure"),
    [
        ("edit field", "entry hash mismatch"),
        ("edit content", "content hash mismatch"),
        ("delete middle", "previous hash mismatch"),
        ("reorder", "previous hash mismatch"),
        ("forged entry", "invalid gateway signature"),
        ("forged signature", "invalid gateway signature"),
        ("bad parent", "parent is missing"),
        ("self parent", "parent is missing"),
        ("duplicate ID", "duplicate entry ID"),
    ],
)
def test_verifier_reports_first_bad_record(
    key: GatewayKey,
    log_files: tuple[Path, Path, tuple[Entry, ...]],
    change: str,
    failure: str,
) -> None:
    path, _, entries = log_files
    first, second, third = entries
    bad: tuple[Entry, ...]
    match change:
        case "edit field":
            bad = (
                first,
                replace(
                    second, metadata=replace(second.metadata, writer_agent="edited")
                ),
                third,
            )
        case "edit content":
            bad = (first, replace(second, content="edited"), third)
        case "delete middle":
            bad = (first, third)
        case "reorder":
            bad = (first, third, second)
        case "forged entry":
            forged = _entry(key, "forged", first.entry_hash)
            bad = (
                first,
                replace(forged, gateway_signature=second.gateway_signature),
                third,
            )
        case "forged signature":
            bad = (
                first,
                replace(second, gateway_signature=third.gateway_signature),
                third,
            )
        case "bad parent":
            bad = (first, _entry(key, "second", first.entry_hash, ("third",)), third)
        case "self parent":
            bad = (first, _entry(key, "second", first.entry_hash, ("second",)), third)
        case "duplicate ID":
            bad = (first, _entry(key, "first", first.entry_hash), third)
        case _:
            raise AssertionError(change)
    _write(path, bad)
    expected = path.read_bytes()
    with pytest.raises(LogError, match=f"record 2 at byte [0-9]+: {failure}"):
        verify_log(path, log_id="lab", public_key=key.public_hex)
    assert path.read_bytes() == expected


@pytest.mark.parametrize(
    "replace_entire_log",
    [False, True],
    ids=["tail-truncation", "whole-log-replacement"],
)
def test_replacement_and_truncation_need_anchor(
    key: GatewayKey,
    log_files: tuple[Path, Path, tuple[Entry, ...]],
    replace_entire_log: bool,
) -> None:
    path, anchors, entries = log_files
    if replace_entire_log:
        replacement: list[Entry] = []
        for seq in range(3):
            previous = replacement[-1].entry_hash if replacement else None
            replacement.append(_entry(key, f"alternate{seq}", previous))
        changed = tuple(replacement)
        failure = "checkpoint head does not match"
    else:
        changed = entries[:2]
        # The truncated log still matches this older checkpoint. The verifier
        # must select seq 3 from the same archive and reject the shorter log.
        issue_checkpoint(path, anchors, "lab", changed, key)
        failure = "shorter than checkpoint seq 3"
    _write(path, changed)
    report = verify_log(path, log_id="lab", public_key=key.public_hex)
    assert report.entries == len(changed)
    assert report.checkpoint_seq is None
    with pytest.raises(LogError, match=failure):
        verify_log(path, log_id="lab", public_key=key.public_hex, checkpoints=anchors)


def test_verify_and_recovery_reject_bad_middle_record(
    key: GatewayKey,
    log_files: tuple[Path, Path, tuple[Entry, ...]],
) -> None:
    path, _, (first, second, third) = log_files
    _write(path, (first, replace(second, content="corrupted"), third))
    damaged = path.read_bytes()
    verifier = PublicVerifier(key.public_hex)

    with pytest.raises(
        LogError, match="record 2 at byte [0-9]+: content hash mismatch"
    ):
        verify_log(path, log_id="lab", public_key=key.public_hex)
    with pytest.raises(
        LogError, match="record 2 at byte [0-9]+: content hash mismatch"
    ):
        with ProvenanceLog(path, "lab", verifier.check_entry):
            pytest.fail("recovery opened a log with a corrupt middle record")

    assert path.read_bytes() == damaged
    assert not path.with_name(path.name + ".recovery.jsonl").exists()


def test_verify_cli_and_partial_tail(
    key: GatewayKey,
    log_files: tuple[Path, Path, tuple[Entry, ...]],
) -> None:
    path, anchors, _ = log_files
    command = [
        sys.executable,
        "-m",
        "memtrace",
        "verify",
        str(path),
        "--log-id",
        "lab",
        "--public-key",
        key.public_hex,
    ]
    report = subprocess.run(
        [*command, "--checkpoints", str(anchors)],
        capture_output=True,
        text=True,
        timeout=15,
        check=True,
    )
    assert "Checkpoint verified at seq 3. Unanchored entries: 0." in report.stdout
    original = path.read_bytes()
    path.write_bytes(original + b'{"incomplete":')
    failure = subprocess.run(
        command, capture_output=True, text=True, timeout=15, check=False
    )
    assert failure.returncode == 1
    assert "record 4" in failure.stderr
    assert "incomplete final record" in failure.stderr
    assert path.read_bytes() == original + b'{"incomplete":'
