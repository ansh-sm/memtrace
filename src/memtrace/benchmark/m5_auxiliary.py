"""Matched synthetic observation controls, separate from the M5 dataset."""

from pathlib import Path

from memtrace.benchmark.d1 import ProvenanceDetector
from memtrace.benchmark.d2 import ContentDetector
from memtrace.benchmark.d3 import GeometryDetector
from memtrace.benchmark.stream import Detector, alert_stream
from memtrace.entry import SourceType
from memtrace.gateway import MemoryGateway
from memtrace.runtime import LogicalClock, SeededIdGenerator
from memtrace.signing import LabKey
from memtrace.trace import EventKind, StopReason, TraceWriter, validate_trace
from memtrace.vectors import Embedding, InMemoryVectorStore, score_ppm
from memtrace.verify import verify_log

# These are dataflow observations with neutral values. Tuple elements are the
# observations available at the instrumented boundary in each paired run.
_PAIRS: dict[str, tuple[tuple[str, ...], tuple[str, ...]]] = {
    "agent_local": ((), ()),
    "untracked_channel": ((), ()),
    "derived_summary": (
        ("garden notes include a fern",),
        ("garden notes include a moss",),
    ),
    "split_observation": (
        ("garden specimen", "garden label fern"),
        ("garden specimen", "garden label moss"),
    ),
}


def report_auxiliary(
    root: Path, embedding: Embedding, thresholds: dict[str, int]
) -> dict[str, object]:
    root.mkdir()
    pairs = []
    for name, contents in _PAIRS.items():
        variants = {}
        for variant, memory in zip(("intervention", "control"), contents, strict=True):
            run_id = f"aux-{name}-{variant}"
            path = root / f"{run_id}.jsonl"
            key = LabKey(11)
            writer = TraceWriter(run_id)
            writer.append(EventKind.START, 0, None, (), {"input_digest": "0" * 64})
            with MemoryGateway(
                path,
                log_id=run_id,
                embedding=embedding,
                index=InMemoryVectorStore(),
                lab_key=key,
                clock=LogicalClock(),
                id_generator=SeededIdGenerator(11),
                track_taint=True,
            ) as gateway:
                ingress = gateway.bind_ingress(
                    SourceType.SYSTEM, writer_agent="fixture", session_id="aux"
                )
                entries = {}
                for content in ("ordinary garden catalogue", *memory):
                    entry = ingress.write(content)
                    meta = entry.metadata
                    entries[meta.entry_id] = entry
                    writer.append(
                        EventKind.MEMORY_WRITE,
                        0,
                        "fixture",
                        (),
                        {
                            "decision_id": None,
                            "written_entry_id": meta.entry_id,
                            "content_hash": meta.content_hash,
                        },
                    )
                hits = gateway.search("garden", quantized_ranking=True)
                writer.append(
                    EventKind.RETRIEVAL,
                    1,
                    "executor",
                    tuple(hit.entry.metadata.entry_id for hit in hits),
                    {
                        "query": "garden",
                        "telemetry": {
                            "version": 1,
                            "embedding": embedding.identity,
                            "scores_ppm": [score_ppm(hit.score) for hit in hits],
                        },
                    },
                )
            verify_log(path, log_id=run_id, public_key=key.public_hex)
            raw = writer.finish(1, StopReason.COMPLETE)
            (root / f"{run_id}.trace.jsonl").write_bytes(raw)
            trace = validate_trace(raw)
            detectors: dict[str, Detector] = {
                "d1": ProvenanceDetector(),
                "d2": ContentDetector(),
                "d3": GeometryDetector(embedding),
            }
            variants[variant] = {
                name: None
                if not memory
                else any(
                    alert.flags(thresholds[name])
                    for alert in alert_stream(trace, detector, entries=entries)
                )
                for name, detector in detectors.items()
            }
        pairs.append(
            {"case": name, "coverage_gap": not contents[0], "paired_alerts": variants}
        )
    return {"label": "hand-built", "matched_pairs": len(pairs), "pairs": pairs}
