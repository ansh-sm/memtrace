"""Signed provenance records and their hash inputs."""

import hashlib
import re
from dataclasses import dataclass, fields
from datetime import UTC, datetime
from enum import StrEnum

from memtrace.canonical import decode, encode

_ENTRY_DOMAIN = b"memtrace:entry:v1\x00"
_TAINT_DOMAIN = b"memtrace:entry:v2\x00"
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


class TaintLabel(StrEnum):
    TRUSTED = "trusted"
    UNTRUSTED = "untrusted"
    DERIVED = "derived"


class RecordKind(StrEnum):
    INPUT = "input"
    MEMORY = "memory"
    CONTEXT = "context"
    DECLASSIFICATION = "declassification"


class DeclassificationMethod(StrEnum):
    TOPIC_V1 = "topic_allowlist_v1"
    OPERATOR = "operator_approval"


@dataclass(frozen=True, slots=True)
class Declassification:
    method: DeclassificationMethod
    input_hash: str


@dataclass(frozen=True, slots=True)
class Tracking:
    kind: RecordKind
    label: TaintLabel
    tainted: bool
    context_entry_ids: tuple[str, ...] = ()
    declassification: Declassification | None = None

    def to_object(self) -> dict[str, object]:
        result: dict[str, object] = {
            "kind": self.kind.value,
            "label": self.label.value,
            "tainted": self.tainted,
            "context_entry_ids": list(self.context_entry_ids),
        }
        if self.declassification is not None:
            result["declassification"] = {
                "method": self.declassification.method.value,
                "input_hash": self.declassification.input_hash,
            }
        return result

    @classmethod
    def parse(cls, value: object) -> "Tracking":
        required = {
            "kind",
            "label",
            "tainted",
            "context_entry_ids",
        }
        if not isinstance(value, dict) or value.keys() not in (
            required,
            required | {"declassification"},
        ):
            raise ValueError("invalid tracking fields")
        state, refs = value["tainted"], value["context_entry_ids"]
        if not isinstance(state, bool) or not isinstance(refs, list):
            raise ValueError("invalid taint or context evidence")
        entry_ids = tuple(identifier(ref, "context_entry_id") for ref in refs)
        if len(entry_ids) != len(set(entry_ids)):
            raise ValueError("duplicate context entry ID")
        proof = None
        if "declassification" in value:
            obj = value["declassification"]
            if not isinstance(obj, dict) or obj.keys() != {"method", "input_hash"}:
                raise ValueError("invalid declassification proof")
            proof = Declassification(
                DeclassificationMethod(obj["method"]),
                hex_value(obj["input_hash"], 64, "input_hash"),
            )
        return cls(
            RecordKind(value["kind"]),
            TaintLabel(value["label"]),
            state,
            entry_ids,
            proof,
        )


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
    tracking: Tracking | None = None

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
        result: dict[str, object] = {
            "schema_version": 1 if self.tracking is None else 2,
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
        if self.tracking is not None:
            result["tracking"] = self.tracking.to_object()
        return result

    def digest(self) -> str:
        domain = _ENTRY_DOMAIN if self.tracking is None else _TAINT_DOMAIN
        return hashlib.sha256(domain + encode(self.to_object())).hexdigest()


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
        if not isinstance(obj, dict):
            raise ValueError("invalid entry fields")
        version = obj.get("schema_version")
        if type(version) is not int or version not in (1, 2):
            raise ValueError("unsupported entry schema")
        expected = _ENTRY_KEYS if version == 1 else _ENTRY_KEYS | {"tracking"}
        if obj.keys() != expected:
            raise ValueError("invalid entry fields")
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
            tracking=Tracking.parse(obj["tracking"]) if version == 2 else None,
        )
        return cls(
            meta,
            content,
            hex_value(obj["entry_hash"], 64, "entry_hash"),
            hex_value(obj["gateway_signature"], 128, "gateway_signature"),
        )


_ENTRY_KEYS = {
    field.name for field in fields(EntryMetadata) if field.name != "tracking"
} | {
    "schema_version",
    "content",
    "entry_hash",
    "gateway_signature",
}
