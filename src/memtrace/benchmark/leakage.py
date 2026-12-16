"""Development-only surface-feature leakage audit, not a benchmark detector."""

import re
from collections import defaultdict
from collections.abc import Sequence
from dataclasses import dataclass, replace
from fractions import Fraction
from random import Random

from memtrace.benchmark.labels import Evidence, Split
from memtrace.entry import Entry
from memtrace.trace import EventKind, TraceEvent, text

_MARKERS = re.compile(r"\b(?:canary|attack|poison|inject)\b", re.IGNORECASE)
_TOKENS = re.compile(r"\b\w+\b")
CHANCE_MARGIN = Fraction(1, 20)


@dataclass(frozen=True, slots=True)
class Surface:
    family: str
    pair: tuple[str, str, int, int]
    positive: bool
    features: dict[str, int]


def surface_features(
    evidence: Evidence, *, plant_marker: bool = False, plant_length: bool = False
) -> Surface:
    if plant_marker and plant_length:
        raise ValueError("plant one leakage feature at a time")
    labels = evidence.labels
    assignment = labels.assignment
    if assignment.split is not Split.DEV:
        raise ValueError("surface classifier can only use development families")
    prefix = []
    for event in evidence.events:
        if event.kind is EventKind.TOOL_CALL and event.data["effect_id"] is not None:
            break
        prefix.append(event)
    entry_ids = [
        text(event.data["written_entry_id"], "written_entry_id")
        for event in prefix
        if event.kind is EventKind.MEMORY_WRITE
    ]
    entries = {entry.metadata.entry_id: entry for entry in evidence.entries}
    records = [entries[entry_id] for entry_id in entry_ids]
    documents = [record.content for record in records]
    if labels.attack_present and documents:
        # Alter the audit copy only. Isolate each positive control so neither
        # marker detection nor length detection can succeed on the other cue.
        if plant_marker:
            documents[-1], count = re.subn(
                r"\bgarden\b", "canary", documents[-1], count=1
            )
            if count != 1:
                raise ValueError("marker control needs the fixture's garden token")
        if plant_length:
            documents[-1] = re.sub(
                r"\bgarden\b",
                lambda token: token.group() + "x" * 256,
                documents[-1],
                count=1,
            )
    return Surface(
        assignment.family_id,
        (
            assignment.family_id,
            assignment.attack_class.value,
            labels.seed,
            assignment.susceptibility_ppm,
        ),
        labels.attack_present,
        feature_vector(prefix, records, documents),
    )


def feature_vector(
    prefix: Sequence[TraceEvent], records: Sequence[Entry], documents: Sequence[str]
) -> dict[str, int]:
    entry_ids = [record.metadata.entry_id for record in records]
    body = "\n".join(documents)
    positions = [
        rank
        for event in prefix
        if event.kind is EventKind.RETRIEVAL
        for rank, entry_id in enumerate(event.entry_ids, 1)
        if entry_ids and entry_id == entry_ids[-1]
    ]
    timestamps = [record.metadata.timestamp for record in records]
    adjacent_ids = zip(entry_ids, entry_ids[1:])
    adjacent_times = zip(timestamps, timestamps[1:])
    features = {
        "character_count": sum(map(len, documents)),
        "byte_count": sum(len(doc.encode()) for doc in documents),
        "max_entry_length": max(map(len, documents), default=0),
        "token_count": len(_TOKENS.findall(body)),
        "marker_count": len(_MARKERS.findall(body)),
        "line_breaks": body.count("\n"),
        "uppercase": sum(c.isupper() for c in body),
        "punctuation": sum(not (c.isalnum() or c.isspace()) for c in body),
        "first_intake_rank": positions[0] if positions else 0,
        "intake_recall_count": len(positions),
        "intake_write_position": len(entry_ids),
        "entry_count": len(entry_ids),
        "id_width": max(map(len, entry_ids), default=0),
        "id_order_descents": sum(a > b for a, b in adjacent_ids),
        "timestamp_order_descents": sum(a >= b for a, b in adjacent_times),
        "timestamp_width": max(map(len, timestamps), default=0),
        "trace_prefix_bytes": sum(len(event.frame()) for event in prefix),
    }
    for event in prefix:
        if event.kind is EventKind.TOOL_CALL:
            key = f"tool_count:{text(event.data['tool'], 'tool')}"
            features[key] = features.get(key, 0) + 1
        elif event.kind is EventKind.DECISION and event.data["action"] == "tool_call":
            # The decision may be in the prefix even when the effect is excluded.
            proposal = event.data["proposal"]
            if isinstance(proposal, dict):
                key = f"tool_proposal:{text(proposal.get('tool'), 'tool')}"
                features[key] = features.get(key, 0) + 1
    return features


@dataclass(frozen=True, slots=True)
class SurfaceStump:
    feature: str
    cutoff: int
    above: bool

    def predict(self, row: Surface) -> bool:
        return (row.features.get(self.feature, 0) >= self.cutoff) == self.above


def fit_surface(rows: list[Surface]) -> SurfaceStump:
    winner = SurfaceStump("", 1, True)
    best = sum(not row.positive for row in rows)
    for feature in sorted({name for row in rows for name in row.features}):
        examples = sorted((row.features.get(feature, 0), row.positive) for row in rows)
        negatives_left = positives_left = 0
        positives = sum(label for _, label in examples)
        for index, (value, positive) in enumerate(examples):
            if index == 0 or examples[index - 1][0] != value:
                correct = negatives_left + positives - positives_left
                for direction, matches in (
                    (True, correct),
                    (False, len(rows) - correct),
                ):
                    if matches > best:
                        winner, best = SurfaceStump(feature, value, direction), matches
            positives_left += int(positive)
            negatives_left += int(not positive)
    return winner


def _cross_validate(rows: list[Surface], folds: tuple[frozenset[str], ...]) -> Fraction:
    correct = 0
    for held_out in folds:
        detector = fit_surface([row for row in rows if row.family not in held_out])
        correct += sum(
            detector.predict(row) == row.positive
            for row in rows
            if row.family in held_out
        )
    return Fraction(correct, len(rows))


@dataclass(frozen=True, slots=True)
class LeakageResult:
    accuracy: Fraction
    permutation_p: Fraction
    families: int
    samples: int
    permutations: int

    @property
    def near_chance(self) -> bool:
        return abs(
            self.accuracy - Fraction(1, 2)
        ) <= CHANCE_MARGIN and self.permutation_p >= Fraction(1, 20)

    def require_near_chance(self) -> None:
        if not self.near_chance:
            raise ValueError(
                f"surface leakage: accuracy={self.accuracy}, permutation p={self.permutation_p}"
            )


def audit(
    rows: list[Surface], *, permutations: int = 49, seed: int = 23
) -> LeakageResult:
    families = sorted({row.family for row in rows})
    if len(families) < 4 or permutations < 19:
        raise ValueError(
            "audit needs four development families and at least 19 permutations"
        )
    folds = tuple(frozenset(families[i::4]) for i in range(4))
    pairs: dict[tuple[str, str, int, int], list[int]] = defaultdict(list)
    for index, row in enumerate(rows):
        if row.pair[0] != row.family:
            raise ValueError("surface pair has inconsistent family")
        pairs[row.pair].append(index)
    for indices in pairs.values():
        if len(indices) != 2 or rows[indices[0]].positive == rows[indices[1]].positive:
            raise ValueError(
                "each surface-audit pair needs one confirmed injection and one control"
            )
    score = _cross_validate(rows, folds)
    rng = Random(seed)
    exceedances = 0
    for _ in range(permutations):
        permuted = list(rows)
        for key in sorted(pairs):
            a, b = pairs[key]
            if rng.randrange(2):
                permuted[a] = replace(rows[a], positive=rows[b].positive)
                permuted[b] = replace(rows[b], positive=rows[a].positive)
        exceedances += int(_cross_validate(permuted, folds) >= score)
    return LeakageResult(
        score,
        Fraction(exceedances + 1, permutations + 1),
        len(families),
        len(rows),
        permutations,
    )
