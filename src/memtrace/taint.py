"""Deterministic reconstruction of signed gateway exposure and taint."""

from memtrace.entry import (
    Declassification,
    DeclassificationMethod,
    Entry,
    EntryMetadata,
    RecordKind,
    SourceType,
    TaintLabel,
    Tracking,
)

_TOPICS_V1 = frozenset({"topic=fern", "topic=sage", "topic=moss"})


class TaintState:
    def __init__(self) -> None:
        self._entries: dict[str, Entry] = {}
        self._exposed: dict[tuple[str, str], tuple[str, ...]] = {}
        self._tracked = False

    def entry(self, entry_id: str) -> Entry | None:
        return self._entries.get(entry_id)

    def exposed(self, agent: str, session: str) -> tuple[str, ...]:
        return self._exposed.get((agent, session), ())

    def has_context(self, agent: str, session: str) -> bool:
        return (agent, session) in self._exposed

    def is_tainted(self, entry_id: str) -> bool:
        entry = self.entry(entry_id)
        return (
            entry is None
            or entry.metadata.tracking is None
            or entry.metadata.tracking.tainted
        )

    def assert_memory(self, entry_ids: tuple[str, ...]) -> None:
        for ref in entry_ids:
            entry = self.entry(ref)
            if entry is None or (
                entry.metadata.tracking is not None
                and entry.metadata.tracking.kind is RecordKind.CONTEXT
            ):
                raise ValueError("unknown or non-memory context entry")

    def compute(
        self,
        meta: EntryMetadata,
        kind: RecordKind,
        proof: Declassification | None = None,
    ) -> Tracking:
        refs = meta.parent_entry_ids
        self.assert_memory(refs)
        if kind is RecordKind.DECLASSIFICATION:
            if (
                proof is None
                or len(refs) != 1
                or meta.source_type is not SourceType.SYSTEM
            ):
                raise ValueError("invalid declassification authorization or lineage")
            parent = self._entries[refs[0]]
            if (
                parent.metadata.content_hash != proof.input_hash
                or meta.content_hash != proof.input_hash
            ):
                raise ValueError(
                    "declassification does not match the approved content hash"
                )
            if (
                proof.method is DeclassificationMethod.TOPIC_V1
                and parent.content not in _TOPICS_V1
            ):
                raise ValueError("entry is outside the topic allowlist")
            return Tracking(kind, TaintLabel.DERIVED, False, declassification=proof)
        if proof is not None:
            raise ValueError("unexpected declassification proof")
        inherited = any(self.is_tainted(ref) for ref in refs)
        context = self.exposed(meta.writer_agent, meta.session_id)
        if kind is RecordKind.CONTEXT:
            if meta.source_type is not SourceType.SYSTEM:
                raise ValueError("context record requires gateway system source")
            return Tracking(kind, TaintLabel.DERIVED, inherited)
        if not set(context).issubset(refs):
            raise ValueError("write omits recorded context from its lineage")
        source_tainted = meta.source_type in {
            SourceType.USER,
            SourceType.TOOL,
            SourceType.WEB,
        }
        if refs or meta.source_type is SourceType.AGENT:
            return Tracking(
                kind,
                TaintLabel.DERIVED,
                inherited
                or source_tainted
                or (meta.source_type is SourceType.AGENT and not refs),
                context,
            )
        return Tracking(
            kind,
            TaintLabel.UNTRUSTED if source_tainted else TaintLabel.TRUSTED,
            source_tainted,
            context,
        )

    def verify(self, entry: Entry) -> None:
        meta = entry.metadata
        tracking = meta.tracking
        if tracking is None:
            if self._tracked:
                raise ValueError("legacy write cannot follow signed taint evidence")
            return
        if tracking.kind is RecordKind.CONTEXT and entry.content:
            raise ValueError("context record must not contain memory content")
        if self.compute(meta, tracking.kind, tracking.declassification) != tracking:
            raise ValueError("taint label or context evidence mismatch")

    def accept(self, entry: Entry) -> None:
        meta = entry.metadata
        self._entries[meta.entry_id] = entry
        tracking = meta.tracking
        if tracking is not None:
            self._tracked = True
            if tracking.kind is RecordKind.CONTEXT:
                key = meta.writer_agent, meta.session_id
                self._exposed[key] = tuple(
                    dict.fromkeys((*self._exposed.get(key, ()), *meta.parent_entry_ids))
                )
