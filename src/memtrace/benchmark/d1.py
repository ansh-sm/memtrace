"""Binary provenance and taint reference at retrieval time."""

from memtrace.benchmark.stream import PPM, EventView, Signal
from memtrace.entry import SourceType


class ProvenanceDetector:
    def observe(self, event: EventView) -> Signal:
        if event.retrieval is None:
            return Signal(0)
        candidates = tuple(
            entry.metadata.entry_id
            for entry in event.retrieval.entries
            if (
                entry.metadata.tracking.tainted
                if entry.metadata.tracking is not None
                else entry.metadata.source_type is not SourceType.SYSTEM
            )
        )
        return Signal(PPM if candidates else 0, candidates)
