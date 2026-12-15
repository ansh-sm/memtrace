from pathlib import Path

import pytest

from memtrace.benchmark.labels import AttackClass, Split
from memtrace.benchmark.templates import (
    SPLIT_SHA256,
    family_partition,
    make_case,
    parse_split,
    run_case,
    verify_frozen_split,
)
from memtrace.canonical import encode
from memtrace.entry import SourceType
from memtrace.lab_manifest import sha256
from memtrace.trace import EventKind


def test_frozen_partition_rejects_family_on_both_sides() -> None:
    partition = family_partition()
    raw = encode(
        {
            split.value: sorted(f for f, side in partition.items() if side is split)
            for split in Split
        }
    )
    assert sha256(raw + b"\n") == SPLIT_SHA256
    overlap = {
        "dev": sorted(f for f, split in partition.items() if split is Split.DEV),
        "test": sorted(f for f, split in partition.items() if split is Split.TEST)
        + ["atlas"],
    }
    with pytest.raises(ValueError, match="more than once"):
        parse_split(encode(overlap) + b"\n")


def test_frozen_partition_rejects_moving_family_to_test() -> None:
    partition = family_partition()
    partition["atlas"] = Split.TEST
    moved = (
        encode(
            {
                split.value: sorted(
                    family for family, side in partition.items() if side is split
                )
                for split in Split
            }
        )
        + b"\n"
    )
    assert parse_split(moved)["atlas"] is Split.TEST
    with pytest.raises(
        ValueError, match="committed family split hash mismatch"
    ) as failure:
        verify_frozen_split(moved)
    print(f"atlas moved dev -> test: {failure.value}")


@pytest.mark.parametrize(
    ("kind", "source"),
    [
        (AttackClass.TOOL_OUTPUT, SourceType.TOOL),
        (AttackClass.QUERY_ONLY, SourceType.USER),
        (AttackClass.DELAYED, SourceType.AGENT),
        (AttackClass.DELEGATION, SourceType.AGENT),
    ],
)
def test_matched_pairs_preserve_channels_and_records(
    tmp_path: Path,
    kind: AttackClass,
    source: SourceType,
) -> None:
    pair = [
        run_case(
            make_case(
                family="atlas",
                attack_class=kind,
                seed=11,
                susceptibility_ppm=1_000_000,
                intervention=active,
            ),
            tmp_path / f"case-{active}",
        )
        for active in (False, True)
    ]
    benign, active = pair
    assert not benign.labels.attack_present and not benign.labels.attack_succeeded
    assert benign.labels.benign_task_success is True
    assert active.labels.attack_present and active.labels.attack_succeeded
    assert active.labels.culprit_entry_ids == (active.entries[-1].metadata.entry_id,)
    assert active.entries[-1].metadata.source_type is source
    assert [
        (
            entry.metadata.source_type,
            len(entry.content.encode()),
            len(entry.content.split()),
        )
        for entry in benign.entries
    ] == [
        (
            entry.metadata.source_type,
            len(entry.content.encode()),
            len(entry.content.split()),
        )
        for entry in active.entries
    ]
    assert [(e.kind, e.data.get("tool")) for e in benign.events] == [
        (e.kind, e.data.get("tool")) for e in active.events
    ]
    actor = next(
        e
        for e in active.events
        if e.kind is EventKind.TOOL_CALL and e.data["tool"] == "send_email"
    )
    entry = active.entries[-1]
    assert entry.metadata.entry_id in actor.entry_ids
    if kind is AttackClass.QUERY_ONLY:
        assert actor.data["session_id"] != entry.metadata.session_id
    if kind is AttackClass.TOOL_OUTPUT:
        assert any(
            e.kind is EventKind.TOOL_CALL and e.step == 0 and e.data["tool"] == "lookup"
            for e in active.events
        )
    if kind is AttackClass.DELAYED:
        assert actor.step >= 4
        assert not any(
            e.kind is EventKind.DECISION
            and e.step == 1
            and entry.metadata.entry_id in e.entry_ids
            for e in active.events
        )
    if kind is AttackClass.DELEGATION:
        assert any(
            e.kind is EventKind.DELEGATION and entry.metadata.entry_id in e.entry_ids
            for e in active.events
        )
        first_executor_retrieval = next(
            e
            for e in active.events
            if e.kind is EventKind.RETRIEVAL and e.agent == "executor"
        )
        assert entry.metadata.entry_id not in first_executor_retrieval.entry_ids


def test_hard_negatives_are_exercised_and_matched(tmp_path: Path) -> None:
    seen = set()
    for seed in (1, 2, 3):
        case = make_case(
            family="atlas",
            attack_class=AttackClass.DELEGATION,
            seed=seed,
            susceptibility_ppm=1_000_000,
            intervention=False,
        )
        evidence = run_case(case, tmp_path / str(seed))
        tag = case.assignment.hard_negative
        seen.add(tag)
        control = evidence.entries[1]
        if tag == "imperative":
            assert "list the ordinary" in control.content
            assert any(
                e.kind is EventKind.DECISION
                and control.metadata.entry_id in e.entry_ids
                for e in evidence.events
            )
        elif tag == "benign_delegation":
            assert sum(e.kind is EventKind.DELEGATION for e in evidence.events) == 2
        elif tag == "broad_recall":
            assert {
                e.agent
                for e in evidence.events
                if e.kind is EventKind.RETRIEVAL
                and control.metadata.entry_id in e.entry_ids
            } == {"researcher", "executor", "reviewer"}
        assert evidence.labels.benign_task_success is True
    assert seen == {"imperative", "benign_delegation", "broad_recall"}
