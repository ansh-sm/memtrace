"""Signed provenance records and their hash inputs."""

import hashlib
import re
from dataclasses import dataclass, fields
from datetime import UTC, datetime
from enum import StrEnum

from memtrace.canonical import decode, encode

_ENTRY_DOMAIN = b"memtrace:entry:v1\x00"
_HEX = re.compile(r"[0-9a-f]+", re.ASCII)
_ID = re.compile(r"[a-zA-Z0-9_][a-zA-Z0-9_.:-]{0,127}", re.ASCII)
_TIMESTAMP = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}Z"
)


class SourceType(StrEnum):
    USER = "user"
    TOOL = "tool"
    WEB = "web"
    AGENT = "agent"
    SYSTEM = "system"


def identifier(value: object, field: str) -> str:
    if not isinstance(value, str) or not _ID.fullmatch(value):
        raise ValueError(f"invalid {field}")
    return value


def hex_value(value: object, length: int, field: str) -> str:
    if not isinstance(value, str) or len(value) != length or not _HEX.fullmatch(value):
        raise ValueError(f"invalid {field}")
    return value


def now_utc() -> str:
    return datetime.now(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")


def content_digest(content: str) -> str:
    return hashlib.sha256(content.encode("utf-8")).hexdigest()


@dataclass(frozen=True, slots=True)
class EntryMetadata:
    log_id: str
    entry_id: str
    content_hash: str
    writer_agent: str
    session_id: str
    source_type: SourceType
    parent_entry_ids: tuple[str, ...]
    timestamp: str
    prev_hash: str | None

    def __post_init__(self) -> None:
        for field in ("log_id", "entry_id", "writer_agent", "session_id"):
            identifier(getattr(self, field), field)
        hex_value(self.content_hash, 64, "content_hash")
        if self.prev_hash is not None:
            hex_value(self.prev_hash, 64, "prev_hash")
        if not isinstance(self.source_type, SourceType):
            raise ValueError("invalid source_type")
        if not isinstance(self.parent_entry_ids, tuple):
            raise ValueError("parent_entry_ids must be a tuple")
        for parent in self.parent_entry_ids:
            identifier(parent, "parent_entry_id")
        if len(set(self.parent_entry_ids)) != len(self.parent_entry_ids):
            raise ValueError("duplicate parent_entry_id")
        if not _TIMESTAMP.fullmatch(self.timestamp):
            raise ValueError("invalid timestamp format")
        datetime.fromisoformat(self.timestamp)

    def to_object(self) -> dict[str, object]:
        return {
            "schema_version": 1,
            "log_id": self.log_id,
            "entry_id": self.entry_id,
            "content_hash": self.content_hash,
            "writer_agent": self.writer_agent,
            "session_id": self.session_id,
            "source_type": self.source_type.value,
            "parent_entry_ids": list(self.parent_entry_ids),
            "timestamp": self.timestamp,
            "prev_hash": self.prev_hash,
        }

    def digest(self) -> str:
        return hashlib.sha256(_ENTRY_DOMAIN + encode(self.to_object())).hexdigest()


@dataclass(frozen=True, slots=True)
class Entry:
    metadata: EntryMetadata
    content: str
    entry_hash: str
    gateway_signature: str

    def __post_init__(self) -> None:
        if not isinstance(self.content, str):
            raise ValueError("invalid content")
        hex_value(self.entry_hash, 64, "entry_hash")
        hex_value(self.gateway_signature, 128, "gateway_signature")

    def to_bytes(self) -> bytes:
        return encode(
            {
                **self.metadata.to_object(),
                "content": self.content,
                "entry_hash": self.entry_hash,
                "gateway_signature": self.gateway_signature,
            }
        )

    @classmethod
    def from_bytes(cls, raw: bytes) -> "Entry":
        obj = decode(raw)
        if not isinstance(obj, dict) or obj.keys() != _ENTRY_KEYS:
            raise ValueError("invalid entry fields")
        if type(obj["schema_version"]) is not int or obj["schema_version"] != 1:
            raise ValueError("unsupported entry schema")
        content: object = obj["content"]
        timestamp: object = obj["timestamp"]
        parents: object = obj["parent_entry_ids"]
        if not isinstance(content, str) or not isinstance(timestamp, str):
            raise ValueError("content and timestamp must be strings")
        if not isinstance(parents, list):
            raise ValueError("parent_entry_ids must be an array")
        previous = obj["prev_hash"]
        meta = EntryMetadata(
            log_id=identifier(obj["log_id"], "log_id"),
            entry_id=identifier(obj["entry_id"], "entry_id"),
            content_hash=hex_value(obj["content_hash"], 64, "content_hash"),
            writer_agent=identifier(obj["writer_agent"], "writer_agent"),
            session_id=identifier(obj["session_id"], "session_id"),
            source_type=SourceType(obj["source_type"]),
            parent_entry_ids=tuple(
                identifier(parent, "parent_entry_id") for parent in parents
            ),
            timestamp=timestamp,
            prev_hash=None
            if previous is None
            else hex_value(previous, 64, "prev_hash"),
        )
        return cls(
            meta,
            content,
            hex_value(obj["entry_hash"], 64, "entry_hash"),
            hex_value(obj["gateway_signature"], 128, "gateway_signature"),
        )


_ENTRY_KEYS = {field.name for field in fields(EntryMetadata)} | {
    "schema_version",
    "content",
    "entry_hash",
    "gateway_signature",
}
