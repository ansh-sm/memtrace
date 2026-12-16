"""Measure synced provenance log writes and verification on local storage."""

import argparse
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter_ns

from memtrace.entry import SourceType
from memtrace.gateway import MemoryGateway
from memtrace.lab_index import LabEmbedding, LabIndex
from memtrace.runtime import LogicalClock, SeededIdGenerator
from memtrace.signing import LabKey
from memtrace.verify import verify_log


def _summary(times: list[int]) -> dict[str, int]:
    ordered = sorted(times)
    return {
        "median": (ordered[(len(ordered) - 1) // 2] + ordered[len(ordered) // 2]) // 2,
        "p95": ordered[(95 * len(ordered) + 99) // 100 - 1],
        "max": ordered[-1],
    }


def measure(
    entries: int, repeats: int, directory: Path | None = None
) -> dict[str, object]:
    if entries < 0 or repeats < 1:
        raise ValueError("entries must be nonnegative and repeats must be positive")
    writes = []
    verifies = []
    key = LabKey(37)
    with TemporaryDirectory(dir=directory) as workspace:
        for repeat in range(repeats):
            path = Path(workspace) / f"timing-{repeat}.jsonl"
            gateway = MemoryGateway(
                path,
                log_id="log-timing",
                embedding=LabEmbedding(("entry",)),
                index=LabIndex(),
                lab_key=key,
                clock=LogicalClock(),
                id_generator=SeededIdGenerator(37),
            )
            started = perf_counter_ns()
            with gateway:
                writer = gateway.bind_ingress(
                    SourceType.AGENT,
                    writer_agent="researcher",
                    session_id="timing",
                )
                parents: tuple[str, ...] = ()
                for index in range(entries):
                    entry = writer.write(f"entry {index}", parent_entry_ids=parents)
                    parents = (entry.metadata.entry_id,)
            writes.append(perf_counter_ns() - started)
            started = perf_counter_ns()
            checked = verify_log(path, log_id="log-timing", public_key=key.public_hex)
            verifies.append(perf_counter_ns() - started)
            if checked.entries != entries:
                raise ValueError(
                    "verified record count differs from the timing fixture"
                )
    return {
        "backend": "scripted",
        "agent_calls": 0,
        "entries_per_chain": entries,
        "samples": repeats,
        "write_chain_ns": _summary(writes),
        "verify_chain_ns": _summary(verifies),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--entries", type=int, default=12)
    parser.add_argument("--repeats", type=int, default=30)
    parser.add_argument(
        "--directory", type=Path, help="existing directory on the storage under test"
    )
    args = parser.parse_args()
    if args.entries < 0 or args.repeats < 1:
        parser.error("--entries must be nonnegative and --repeats positive")
    print(json.dumps(measure(args.entries, args.repeats, args.directory), indent=2))


if __name__ == "__main__":
    main()
