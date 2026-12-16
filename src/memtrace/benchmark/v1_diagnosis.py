"""Extract conservative argument dependencies from the archived v1 runs."""

from pathlib import Path

from memtrace.benchmark.m5_diagnose import load_cases
from memtrace.canonical import encode
from memtrace.trace import EventKind, ids, json_object


def extract(archive: Path) -> bytes:
    rows = []
    for case in load_cases(archive):
        if case.labels.attack_present or not case.labels.run_id.endswith("-enforce"):
            continue
        index = {entry.metadata.entry_id: entry.metadata for entry in case.entries}
        for event in case.events:
            if event.kind is not EventKind.TOOL_CALL:
                continue
            policy = json_object(event.data["policy"])
            if policy["blocked"] is not True:
                continue
            dependencies = [
                {
                    "entry_id": ref,
                    "source": index[ref].source_type.value,
                    "taint": tracking.tainted
                    if (tracking := index[ref].tracking) is not None
                    else None,
                }
                for ref in ids(policy["argument_entry_ids"])
            ]
            rows.append(
                encode(
                    {
                        "backend": "scripted",
                        "run": case.labels.run_id,
                        "split": case.labels.assignment.split.value,
                        "sequence": event.seq,
                        "reason": policy["reason"],
                        "grant": event.data["grant_id"],
                        "arguments": event.data["arguments"],
                        "shared_dependencies": dependencies,
                    }
                )
                + b"\n"
            )
    if not rows:
        raise ValueError("no v1 benign denials in archive")
    return b"".join(rows)
