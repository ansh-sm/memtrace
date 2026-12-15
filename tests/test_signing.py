import sys
from pathlib import Path

import pytest

from memtrace.checkpoints import issue_checkpoint, newest_checkpoint
from memtrace.entry import Entry, EntryMetadata, SourceType, content_digest
from memtrace.log import LogError, ProvenanceLog
from memtrace.signing import GatewayKey, PublicVerifier


@pytest.fixture(scope="module")
def signing_key(tmp_path_factory: pytest.TempPathFactory) -> GatewayKey:
    key_path = tmp_path_factory.mktemp("signing") / "private" / "gateway.key"
    generated = GatewayKey.generate(key_path)
    loaded = GatewayKey.load(key_path)
    assert generated.public_hex == loaded.public_hex
    return loaded


def _append(log: ProvenanceLog, key: GatewayKey, entry_id: str) -> None:
    meta = EntryMetadata(
        "lab",
        entry_id,
        content_digest(entry_id),
        "agent",
        "session",
        SourceType.TOOL,
        (),
        "2026-12-15T00:00:00.000000Z",
        log.head,
    )
    digest = meta.digest()
    log.append(Entry(meta, entry_id, digest, key.sign(digest)))


def test_private_key_cannot_live_in_worktree(tmp_path: Path) -> None:
    (tmp_path / ".git").write_text("gitdir: linked-worktree")
    key_path = tmp_path / "private" / "gateway.key"
    with pytest.raises(LogError, match="outside every Git worktree"):
        GatewayKey.generate(key_path)
    with pytest.raises(LogError, match="outside every Git worktree"):
        GatewayKey.load(key_path)
    assert not key_path.parent.exists()


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX permissions")
def test_public_key_directory_is_refused(tmp_path: Path) -> None:
    public = tmp_path / "public"
    public.mkdir()
    public.chmod(0o755)
    with pytest.raises(LogError, match="private to the current user"):
        GatewayKey.generate(public / "gateway.key")


def test_signatures_bind_digest(signing_key: GatewayKey) -> None:
    verifier = PublicVerifier(signing_key.public_hex)
    signature = signing_key.sign("1" * 64)
    verifier.check("1" * 64, signature)
    with pytest.raises(LogError, match="invalid gateway signature"):
        verifier.check("2" * 64, signature)


def test_newest_checkpoint_blocks_unsafe_repair(
    tmp_path: Path, signing_key: GatewayKey
) -> None:
    data = tmp_path / "data"
    data.mkdir()
    log_file = data / "provenance.jsonl"
    anchors = tmp_path / "anchors"
    anchors.mkdir()
    verifier = PublicVerifier(signing_key.public_hex)
    with ProvenanceLog(log_file, "lab", verifier.check_entry) as log:
        _append(log, signing_key, "first")
        issue_checkpoint(log_file, anchors, "lab", log.entries, signing_key)
        short_prefix = log_file.read_bytes()
        _append(log, signing_key, "second")
        issue_checkpoint(log_file, anchors, "lab", log.entries, signing_key)
        full_prefix = log_file.read_bytes()
    checkpoint = newest_checkpoint(anchors, log_file, "lab", verifier)
    assert checkpoint.seq == 2
    damaged = short_prefix + b'{"torn":'
    log_file.write_bytes(damaged)
    with pytest.raises(LogError, match="shorter than checkpoint seq 2"):
        with ProvenanceLog(
            log_file,
            "lab",
            verifier.check_entry,
            anchor_check=checkpoint.require_prefix,
        ):
            pytest.fail("repair must fail before truncating")
    assert log_file.read_bytes() == damaged
    assert not data.joinpath("provenance.jsonl.recovery.jsonl").exists()
    log_file.write_bytes(full_prefix + b'{"torn":')
    with ProvenanceLog(
        log_file, "lab", verifier.check_entry, anchor_check=checkpoint.require_prefix
    ):
        assert log_file.read_bytes() == full_prefix
    assert data.joinpath("provenance.jsonl.recovery.jsonl").exists()


def test_checkpoint_requires_separate_directory(
    tmp_path: Path, signing_key: GatewayKey
) -> None:
    with pytest.raises(LogError, match="separate from the log directory"):
        issue_checkpoint(tmp_path / "log.jsonl", tmp_path, "lab", (), signing_key)
