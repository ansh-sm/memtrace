"""Trusted ingress and provenance-backed memory retrieval."""

import math
from collections.abc import Callable
from dataclasses import dataclass, replace
from pathlib import Path
from threading import RLock
from types import TracebackType
from typing import Self

from memtrace.canonical import encode
from memtrace.checkpoints import issue_checkpoint, newest_checkpoint
from memtrace.entry import (
    Declassification,
    DeclassificationMethod,
    Entry,
    EntryMetadata,
    RecordKind,
    SourceType,
    content_digest,
    identifier,
    now_utc,
)
from memtrace.log import AnchorCheck, LogError, ProvenanceLog
from memtrace.runtime import Clock, IdGenerator, random_entry_id
from memtrace.signing import GatewayKey, LabKey, PublicVerifier, default_key_path
from memtrace.vectors import (
    Embedding,
    SQLiteVectorStore,
    VectorStore,
    normalize,
    score_ppm,
)


@dataclass(frozen=True, slots=True)
class SearchHit:
    entry: Entry
    score: float


@dataclass(frozen=True, slots=True)
class WriteHandle:
    """A capability bound to the observed channel, writer and session."""

    _write: Callable[[str, tuple[str, ...]], Entry]

    def write(self, content: str, *, parent_entry_ids: tuple[str, ...] = ()) -> Entry:
        return self._write(content, parent_entry_ids)


@dataclass(frozen=True, slots=True)
class TopicAllowlist:
    """Select the gateway's fixed, versioned topic validator."""


@dataclass(frozen=True, slots=True)
class DeclassificationOperator:
    _approve: Callable[[str, str], Entry]

    def approve(self, entry_id: str, content_hash: str) -> Entry:
        return self._approve(entry_id, content_hash)


class MemoryGateway:
    def __init__(
        self,
        log_path: Path,
        *,
        log_id: str,
        embedding: Embedding,
        index: VectorStore,
        key_path: Path | None = None,
        checkpoints: Path | None = None,
        clock: Clock = now_utc,
        id_generator: IdGenerator = random_entry_id,
        lab_key: LabKey | None = None,
        track_taint: bool = False,
    ) -> None:
        self._log_path = log_path.resolve()
        self._log_id = identifier(log_id, "log_id")
        self._key_path = key_path
        self._checkpoint_dir = checkpoints
        self._embedding = embedding
        self._index = index
        self._clock = clock
        self._id_generator = id_generator
        self._lab_key = lab_key
        self._track_taint = track_taint
        if lab_key is not None and (
            not isinstance(lab_key, LabKey)
            or key_path is not None
            or checkpoints is not None
        ):
            raise LogError(
                "a lab signer cannot use an operator key path or checkpoint archive"
            )
        self._mutex = RLock()
        self._log: ProvenanceLog | None = None
        self._key: GatewayKey | LabKey | None = None
        secret_path = (
            key_path if key_path is not None else default_key_path()
        ).resolve()
        provenance = {
            self._log_path,
            self._log_path.with_name(self._log_path.name + ".lock"),
            self._log_path.with_name(self._log_path.name + ".recovery.jsonl"),
        }
        if secret_path in provenance:
            raise ValueError("key and provenance files must be separate")
        if isinstance(index, SQLiteVectorStore):
            sqlite_paths = {index.path} | {
                index.path.with_name(index.path.name + suffix)
                for suffix in ("-journal", "-shm", "-wal")
            }
            if (provenance | {secret_path}) & sqlite_paths:
                raise ValueError("index and provenance files must be separate")

    def __enter__(self) -> Self:
        with self._mutex:
            if self._log is not None:
                raise LogError("gateway is already open")
            key = (
                self._lab_key
                if self._lab_key is not None
                else GatewayKey.load(self._key_path)
            )
            verifier = PublicVerifier(key.public_hex)
            anchor_check: AnchorCheck | None = None
            checkpoint_dir = self._checkpoint_dir
            if checkpoint_dir is not None:

                def check_latest(entries: tuple[Entry, ...]) -> None:
                    # This callback runs while the log holds its writer lock.
                    anchor = newest_checkpoint(
                        checkpoint_dir, self._log_path, self._log_id, verifier
                    )
                    anchor.require_prefix(entries)

                anchor_check = check_latest
            self._log = ProvenanceLog(
                self._log_path,
                self._log_id,
                verifier.check_entry,
                anchor_check=anchor_check,
                clock=self._clock,
            ).__enter__()
            self._key = key
            return self

    def _state(self) -> tuple[ProvenanceLog, GatewayKey | LabKey]:
        if self._log is None or self._key is None:
            raise LogError("gateway is closed")
        return self._log, self._key

    def bind_ingress(
        self, channel: SourceType, *, writer_agent: str, session_id: str
    ) -> WriteHandle:
        """Called by trusted ingress; only the returned handle goes to the agent."""
        if not isinstance(channel, SourceType):
            raise ValueError("invalid observed ingress channel")
        identifier(writer_agent, "writer_agent")
        identifier(session_id, "session_id")
        with self._mutex:
            bound_log, _ = self._state()

        def write(content: str, parents: tuple[str, ...]) -> Entry:
            with self._mutex:
                log, key = self._state()
                if log is not bound_log:
                    raise LogError("write handle belongs to a previous gateway session")
                return self._append(
                    log,
                    key,
                    content,
                    writer_agent,
                    session_id,
                    channel,
                    parents,
                    RecordKind.MEMORY,
                )

        return WriteHandle(write)

    def _append(
        self,
        log: ProvenanceLog,
        key: GatewayKey | LabKey,
        content: str,
        agent: str,
        session: str,
        source: SourceType,
        parents: tuple[str, ...],
        kind: RecordKind,
        proof: Declassification | None = None,
    ) -> Entry:
        if self._track_taint and kind in (RecordKind.MEMORY, RecordKind.INPUT):
            parents = tuple(
                dict.fromkeys((*parents, *log.taint.exposed(agent, session)))
            )
        meta = EntryMetadata(
            log.log_id,
            self._id_generator(),
            content_digest(content),
            agent,
            session,
            source,
            parents,
            self._clock(),
            log.head,
        )
        if self._track_taint:
            meta = replace(meta, tracking=log.taint.compute(meta, kind, proof))
        digest = meta.digest()
        entry = Entry(meta, content, digest, key.sign(digest))
        log.append(entry)
        return entry

    def declassify(self, entry_id: str, validator: TopicAllowlist) -> Entry:
        if type(validator) is not TopicAllowlist:
            raise ValueError(
                "only the built-in deterministic topic allowlist is accepted"
            )
        with self._mutex:
            log, _ = self._state()
            entry = log.taint.entry(entry_id)
            if entry is None:
                raise ValueError("unknown declassification input")
            return self._declassify(
                entry_id, entry.metadata.content_hash, DeclassificationMethod.TOPIC_V1
            )

    def bind_declassification_operator(self) -> DeclassificationOperator:
        """Trusted composition issues this handle only at authenticated ingress."""
        with self._mutex:
            bound_log, _ = self._state()

        def approve(entry_id: str, content_hash: str) -> Entry:
            with self._mutex:
                log, _ = self._state()
                if log is not bound_log:
                    raise LogError(
                        "declassification handle belongs to a previous gateway session"
                    )
                return self._declassify(
                    entry_id, content_hash, DeclassificationMethod.OPERATOR
                )

        return DeclassificationOperator(approve)

    def _declassify(
        self, entry_id: str, input_hash: str, method: DeclassificationMethod
    ) -> Entry:
        if not self._track_taint:
            raise LogError("gateway taint tracking is disabled")
        log, key = self._state()
        entry = log.taint.entry(entry_id)
        if entry is None:
            raise ValueError("unknown declassification input")
        return self._append(
            log,
            key,
            entry.content,
            "declassifier",
            entry.metadata.session_id,
            SourceType.SYSTEM,
            (entry_id,),
            RecordKind.DECLASSIFICATION,
            Declassification(method, input_hash),
        )

    def record_input(
        self,
        content: str,
        *,
        agent: str,
        session: str,
        source: SourceType,
        parents: tuple[str, ...] = (),
    ) -> Entry:
        """Record harness-delivered text without making it searchable."""
        if not self._track_taint:
            raise LogError("gateway taint tracking is disabled")
        with self._mutex:
            log, key = self._state()
            return self._append(
                log, key, content, agent, session, source, parents, RecordKind.INPUT
            )

    def record_context(
        self, *, agent: str, session: str, entry_ids: tuple[str, ...]
    ) -> None:
        """Trusted harness records entries actually supplied to a turn."""
        if not self._track_taint:
            raise LogError("gateway taint tracking is disabled")
        with self._mutex:
            log, key = self._state()
            log.taint.assert_memory(entry_ids)
            seen = log.taint.exposed(agent, session)
            delta = tuple(ref for ref in dict.fromkeys(entry_ids) if ref not in seen)
            if delta or not log.taint.has_context(agent, session):
                self._append(
                    log,
                    key,
                    "",
                    agent,
                    session,
                    SourceType.SYSTEM,
                    delta,
                    RecordKind.CONTEXT,
                )

    def context_provenance(
        self, *, agent: str, session: str
    ) -> tuple[tuple[str, ...], bool]:
        """Return accumulated dependencies and conservative argument taint."""
        with self._mutex:
            log, _ = self._state()
            refs = log.taint.exposed(agent, session)
            return refs, not refs or any(log.taint.is_tainted(ref) for ref in refs)

    def argument_entry(
        self, *, agent: str, session: str, entry_id: str
    ) -> Entry | None:
        """Read a resolver-selected entry only if supplied to the agent's context."""
        with self._mutex:
            log, _ = self._state()
            if entry_id not in log.taint.exposed(agent, session):
                return None
            entry = log.taint.entry(entry_id)
            if entry is None or entry.metadata.session_id != session:
                return None
            return entry

    def validated_values(self, refs: tuple[str, ...]) -> frozenset[str]:
        """Read exact values covered by verified deterministic declassifications."""
        with self._mutex:
            log, _ = self._state()
            return frozenset(
                entry.content
                for ref in refs
                if (entry := log.taint.entry(ref)) is not None
                and (tracking := entry.metadata.tracking) is not None
                and not tracking.tainted
                and (proof := tracking.declassification) is not None
                and proof.method is DeclassificationMethod.TOPIC_V1
            )

    def checkpoint(self, directory: Path) -> Path:
        with self._mutex:
            log, key = self._state()
            if isinstance(key, LabKey):
                raise LogError("public lab keys cannot issue operator checkpoints")
            return issue_checkpoint(
                self._log_path, directory, self._log_id, log.entries, key
            )

    def search(
        self, query: str, *, limit: int = 5, quantized_ranking: bool = False
    ) -> list[SearchHit]:
        if type(limit) is not int or limit < 1:
            raise ValueError("search limit must be a positive integer")
        with self._mutex:
            log, _ = self._state()
            entries = {
                entry.metadata.entry_id: entry
                for entry in log.entries
                if entry.metadata.tracking is None
                or entry.metadata.tracking.kind
                in (RecordKind.MEMORY, RecordKind.DECLASSIFICATION)
            }
            model = self._embedding
            dimension = model.dimensions
            if type(dimension) is not int or dimension < 1:
                raise ValueError("embedding dimension must be a positive integer")
            stamp = encode(
                [self._log_id, log.head, len(entries), model.identity, dimension]
            ).decode()
            vector = normalize(model.embed(query), dimension)
            if not self._index.is_current(stamp, len(entries)):
                self._index.rebuild(
                    stamp,
                    (
                        (key, normalize(model.embed(entry.content), dimension))
                        for key, entry in entries.items()
                    ),
                )
            result: list[SearchHit] = []
            candidate_limit = max(1, len(entries)) if quantized_ranking else limit
            for entry_id, score in self._index.search(vector, candidate_limit):
                if entry_id not in entries or not math.isfinite(score):
                    raise LogError("vector index returned an invalid hit")
                result.append(SearchHit(entries[entry_id], score))
            if quantized_ranking:
                result.sort(
                    key=lambda hit: (-score_ppm(hit.score), hit.entry.metadata.entry_id)
                )
                return result[:limit]
            return result

    def __exit__(
        self,
        kind: type[BaseException] | None,
        error: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        with self._mutex:
            log, self._log = self._log, None
            self._key = None
            if log is not None:
                log.close()
