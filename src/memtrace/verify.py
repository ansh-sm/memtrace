"""Read-only provenance verification."""

from dataclasses import dataclass
from pathlib import Path

from memtrace.checkpoints import newest_checkpoint
from memtrace.entry import identifier
from memtrace.log import LogError, scan
from memtrace.signing import PublicVerifier


@dataclass(frozen=True, slots=True)
class Verification:
    entries: int
    head_hash: str | None
    checkpoint_seq: int | None


def verify_log(
    path: Path,
    *,
    log_id: str,
    public_key: str,
    checkpoints: Path | None = None,
) -> Verification:
    identifier(log_id, "log_id")
    verifier = PublicVerifier(public_key)
    with path.open("rb") as stream:
        entries, partial = scan(stream, log_id, verifier.check_entry)
    if partial is not None:
        offset, _ = partial
        raise LogError(
            f"record {len(entries) + 1} at byte {offset}: incomplete final record"
        )
    seq = None
    if checkpoints is not None:
        anchor = newest_checkpoint(checkpoints, path, log_id, verifier)
        anchor.require_prefix(entries)
        seq = anchor.seq
    return Verification(len(entries), entries[-1].entry_hash if entries else None, seq)
