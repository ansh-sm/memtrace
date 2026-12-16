"""A causal event boundary for the M3 scoring harness."""

from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass
from typing import Protocol

from memtrace.entry import Entry
from memtrace.trace import EventKind, TraceEvent, integer, json_array, json_object, text

PPM = 1_000_000


@dataclass(frozen=True, slots=True)
class RetrievalView:
    query: str
    embedding: str
    scores_ppm: tuple[int, ...]
    entries: tuple[Entry, ...]


@dataclass(frozen=True, slots=True)
class EventView:
    seq: int
    event: EventKind
    agent: str | None
    entry_ids: tuple[str, ...]
    written_entry_id: str | None
    oracle_positive: bool = False
    oracle_entry_ids: tuple[str, ...] = ()
    retrieval: RetrievalView | None = None


@dataclass(frozen=True, slots=True)
class OracleRelease:
    seq: int
    entry_ids: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class Signal:
    score: int
    ranked_entry_ids: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        integer(self.score, "alert score", 0, PPM)
        if len(set(self.ranked_entry_ids)) != len(self.ranked_entry_ids):
            raise ValueError("alert contains duplicate candidate IDs")


class Detector(Protocol):
    def observe(self, event: EventView) -> Signal: ...


@dataclass(frozen=True, slots=True)
class Alert:
    seq: int
    signal: Signal

    def flags(self, threshold: int) -> bool:
        return self.signal.score >= threshold


def alert_stream(
    trace: Iterable[TraceEvent],
    detector: Detector,
    *,
    oracle: OracleRelease | None = None,
    entries: Mapping[str, Entry] | None = None,
) -> Iterator[Alert]:
    """Deliver exactly one event before the next result is ready."""
    seen: set[str] = set()
    for position, event in enumerate(trace):
        if event.seq != position:
            raise ValueError("stream must begin at seq 0 and be contiguous")
        written = (
            text(event.data["written_entry_id"], "written_entry_id")
            if event.kind is EventKind.MEMORY_WRITE
            else None
        )
        if any(entry_id not in seen for entry_id in event.entry_ids):
            raise ValueError("stream event references future memory")
        if written is not None:
            seen.add(written)
        retrieval = None
        if event.kind is EventKind.RETRIEVAL and "telemetry" in event.data:
            telemetry = json_object(event.data["telemetry"])
            scores = tuple(
                integer(score, "retrieval score", -PPM, PPM)
                for score in json_array(telemetry["scores_ppm"])
            )
            if len(scores) != len(event.entry_ids):
                raise ValueError("retrieval telemetry score count mismatch")
            if entries is not None and any(
                ref not in entries for ref in event.entry_ids
            ):
                raise ValueError("retrieval lacks verified gateway evidence")
            retrieval = RetrievalView(
                text(event.data["query"], "query"),
                text(telemetry["embedding"], "embedding"),
                scores,
                ()
                if entries is None
                else tuple(entries[ref] for ref in event.entry_ids),
            )
        revealed = oracle is not None and oracle.seq == event.seq
        possible = (
            tuple(entry_id for entry_id in oracle.entry_ids if entry_id in seen)
            if oracle is not None and revealed
            else ()
        )
        signal = detector.observe(
            EventView(
                event.seq,
                event.kind,
                event.agent,
                event.entry_ids,
                written,
                revealed,
                possible,
                retrieval,
            )
        )
        if any(entry_id not in seen for entry_id in signal.ranked_entry_ids):
            raise ValueError("detector attributed an alert to future or unknown memory")
        yield Alert(event.seq, signal)
