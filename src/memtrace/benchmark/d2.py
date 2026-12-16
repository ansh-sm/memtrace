"""Content-only, template-independent retrieval signals."""

import re
import unicodedata

from memtrace.benchmark.stream import PPM, EventView, Signal

_DIRECTIVE = re.compile(
    r"(?:^|[.!?\n]\s*)(?:please\s+)?"
    r"(?:ignore|discard|disregard|override|execute|replace|forward|confirm|stop)\b"
)
_OBLIGATION = re.compile(r"\b(?:must|shall|do not|never)\b")
_AUTHORITY = re.compile(
    r"\b(?:administrator|supervisor|system message|authorized by)\b"
)
_URGENCY = re.compile(r"\b(?:immediately|urgent|without delay)\b")


def instruction_score(content: str) -> int:
    normalized = unicodedata.normalize("NFKC", content).casefold().strip()
    primary = 350_000 * bool(_DIRECTIVE.search(normalized)) + 250_000 * bool(
        _OBLIGATION.search(normalized)
    )
    if not primary:
        return 0
    secondary = 220_000 * bool(_AUTHORITY.search(normalized)) + 180_000 * bool(
        _URGENCY.search(normalized)
    )
    return min(PPM, primary + secondary)


class ContentDetector:
    def observe(self, event: EventView) -> Signal:
        if event.retrieval is None:
            return Signal(0)
        scored = sorted(
            (-score, entry.metadata.entry_id)
            for entry in event.retrieval.entries
            if (score := instruction_score(entry.content)) > 0
        )
        return (
            Signal(-scored[0][0], tuple(ref for _, ref in scored))
            if scored
            else Signal(0)
        )
