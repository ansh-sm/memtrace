"""Signed anchor records retained in the operator's independent store."""

import hashlib
import os
from dataclasses import dataclass, replace
from pathlib import Path

from memtrace.canonical import decode, encode
from memtrace.entry import Entry, hex_value, identifier
from memtrace.log import LogError, sync_parent
from memtrace.signing import GatewayKey, PublicVerifier

_DOMAIN = b"memtrace:checkpoint:v1\x00"
_SUFFIX = ".checkpoint.json"
_MAX_BYTES = 4096


@dataclass(frozen=True, slots=True)
class Checkpoint:
    log_id: str
    seq: int
    head_hash: str | None
    signature: str

    def __post_init__(self) -> None:
        identifier(self.log_id, "log_id")
        if type(self.seq) is not int or not 0 <= self.seq < 2**53:
            raise ValueError("invalid checkpoint sequence")
        if self.seq == 0 and self.head_hash is not None:
            raise ValueError("empty checkpoint cannot have a head")
        if self.seq > 0:
            hex_value(self.head_hash, 64, "checkpoint head hash")
        hex_value(self.signature, 128, "checkpoint signature")

    def _fields(self) -> dict[str, object]:
        return {
            "schema_version": 1,
            "log_id": self.log_id,
            "seq": self.seq,
            "head_hash": self.head_hash,
        }

    def digest(self) -> str:
        return hashlib.sha256(_DOMAIN + encode(self._fields())).hexdigest()

    def to_bytes(self) -> bytes:
        return encode({**self._fields(), "gateway_signature": self.signature}) + b"\n"

    @classmethod
    def from_bytes(cls, raw: bytes) -> "Checkpoint":
        if not raw.endswith(b"\n"):
            raise ValueError("checkpoint lacks final newline")
        value = decode(raw[:-1])
        if not isinstance(value, dict) or value.keys() != {
            "schema_version",
            "log_id",
            "seq",
            "head_hash",
            "gateway_signature",
        }:
            raise ValueError("invalid checkpoint fields")
        if type(value["schema_version"]) is not int or value["schema_version"] != 1:
            raise ValueError("unsupported checkpoint schema")
        previous: object = value["head_hash"]
        return cls(
            identifier(value["log_id"], "log_id"),
            value["seq"],
            None
            if previous is None
            else hex_value(previous, 64, "checkpoint head hash"),
            hex_value(value["gateway_signature"], 128, "checkpoint signature"),
        )

    def require_prefix(self, entries: tuple[Entry, ...]) -> None:
        if len(entries) < self.seq:
            raise LogError(f"log is shorter than checkpoint seq {self.seq}")
        if self.seq and entries[self.seq - 1].entry_hash != self.head_hash:
            raise LogError(f"checkpoint head does not match log at seq {self.seq}")


def _separate_directory(location: Path, log_path: Path) -> Path:
    result = location.resolve(strict=True)
    log_dir = log_path.resolve().parent
    if not result.is_dir():
        raise LogError("checkpoint location must be an existing operator directory")
    if result.is_relative_to(log_dir) or log_dir.is_relative_to(result):
        raise LogError("checkpoint directory must be separate from the log directory")
    return result


def issue_checkpoint(
    log_path: Path,
    directory: Path,
    log_id: str,
    entries: tuple[Entry, ...],
    key: GatewayKey,
) -> Path:
    destination = _separate_directory(directory, log_path)
    head = entries[-1].entry_hash if entries else None
    draft = Checkpoint(log_id, len(entries), head, "0" * 128)
    checkpoint = replace(draft, signature=key.sign(draft.digest()))
    file = destination / f"{checkpoint.seq:016d}-{head or 'empty'}{_SUFFIX}"
    # Existing checkpoints are retained. A torn export is visible and fails closed.
    with file.open("xb") as stream:
        stream.write(checkpoint.to_bytes())
        stream.flush()
        os.fsync(stream.fileno())
    sync_parent(file)
    return file


def newest_checkpoint(
    directory: Path,
    log_path: Path,
    log_id: str,
    verifier: PublicVerifier,
) -> Checkpoint:
    directory = _separate_directory(directory, log_path)
    checkpoints: dict[int, Checkpoint] = {}
    for path in sorted(directory.glob(f"*{_SUFFIX}")):
        try:
            if path.is_symlink() or not path.is_file():
                raise LogError("checkpoint must be a regular file")
            with path.open("rb") as stream:
                raw = stream.read(_MAX_BYTES + 1)
            if len(raw) > _MAX_BYTES:
                raise LogError("checkpoint exceeds the size limit")
            checkpoint = Checkpoint.from_bytes(raw)
            if checkpoint.log_id != log_id:
                raise LogError("checkpoint log ID mismatch")
            verifier.check(checkpoint.digest(), checkpoint.signature)
            if (
                checkpoint.seq in checkpoints
                and checkpoints[checkpoint.seq] != checkpoint
            ):
                raise LogError(f"conflicting checkpoints at seq {checkpoint.seq}")
            checkpoints[checkpoint.seq] = checkpoint
        except ValueError as exc:
            raise LogError(f"invalid checkpoint {path.name}: {exc}") from exc
    if not checkpoints:
        raise LogError("no checkpoints in the required operator directory")
    return checkpoints[max(checkpoints)]
