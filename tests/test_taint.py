from dataclasses import replace
from pathlib import Path

import pytest

from memtrace.entry import Entry, SourceType, TaintLabel
from memtrace.gateway import MemoryGateway
from memtrace.log import LogError
from memtrace.signing import LabKey
from memtrace.vectors import FixedTfidf, InMemoryVectorStore
from memtrace.verify import verify_log


def _gateway(path: Path, *, track: bool = True) -> MemoryGateway:
    return MemoryGateway(
        path,
        log_id="taint",
        embedding=FixedTfidf(("garden",)),
        index=InMemoryVectorStore(),
        lab_key=LabKey(5),
        track_taint=track,
    )


@pytest.mark.parametrize(
    ("source", "label"),
    [
        (SourceType.SYSTEM, TaintLabel.TRUSTED),
        (SourceType.USER, TaintLabel.UNTRUSTED),
        (SourceType.TOOL, TaintLabel.UNTRUSTED),
        (SourceType.WEB, TaintLabel.UNTRUSTED),
        (SourceType.AGENT, TaintLabel.DERIVED),
    ],
)
def test_gateway_labels_source_and_defaults_agent_unknown(
    tmp_path: Path, source: SourceType, label: TaintLabel
) -> None:
    with _gateway(tmp_path / "log.jsonl") as gateway:
        entry = gateway.bind_ingress(
            source, writer_agent="fixture", session_id="s"
        ).write("garden")
        assert entry.metadata.tracking is not None
        assert entry.metadata.tracking.label is label
        assert entry.metadata.tracking.tainted == (source is not SourceType.SYSTEM)


def test_recorded_context_survives_empty_window_and_restart(tmp_path: Path) -> None:
    path = tmp_path / "log.jsonl"
    with _gateway(path) as gateway:
        source = gateway.bind_ingress(
            SourceType.TOOL, writer_agent="fixture", session_id="s"
        ).write("garden")
        gateway.record_context(
            agent="executor", session="s", entry_ids=(source.metadata.entry_id,)
        )
        gateway.record_context(agent="executor", session="s", entry_ids=())
        assert len(gateway.search("garden")) == 1
    with _gateway(path) as gateway:
        result = gateway.bind_ingress(
            SourceType.AGENT, writer_agent="executor", session_id="s"
        ).write("brief note")
    meta = result.metadata
    assert meta.parent_entry_ids == (source.metadata.entry_id,)
    assert (
        meta.tracking is not None
        and meta.tracking.tainted
        and meta.tracking.label is TaintLabel.DERIVED
    )
    assert (
        verify_log(path, log_id="taint", public_key=LabKey(5).public_hex).entries == 3
    )


def test_legacy_taint_and_missing_context_fail_closed(tmp_path: Path) -> None:
    path = tmp_path / "log.jsonl"
    with _gateway(path, track=False) as legacy:
        entry = legacy.bind_ingress(
            SourceType.SYSTEM, writer_agent="fixture", session_id="s"
        ).write("garden")
    with _gateway(path) as gateway:
        assert gateway.context_provenance(agent="executor", session="s") == ((), True)
        with pytest.raises(ValueError, match="unknown"):
            gateway.record_context(
                agent="executor", session="s", entry_ids=("missing",)
            )
        gateway.record_context(
            agent="executor", session="s", entry_ids=(entry.metadata.entry_id,)
        )
        assert gateway.context_provenance(agent="executor", session="s") == (
            (entry.metadata.entry_id,),
            True,
        )
        result = gateway.bind_ingress(
            SourceType.AGENT, writer_agent="executor", session_id="s"
        ).write("note")
        assert result.metadata.tracking is not None and result.metadata.tracking.tainted


def test_verify_recomputes_taint_even_if_wrong_label_is_resigned(
    tmp_path: Path,
) -> None:
    path = tmp_path / "log.jsonl"
    with _gateway(path) as gateway:
        entry = gateway.bind_ingress(
            SourceType.USER, writer_agent="fixture", session_id="s"
        ).write("garden")
    assert entry.metadata.tracking is not None
    changed = replace(
        entry.metadata,
        tracking=replace(
            entry.metadata.tracking, label=TaintLabel.TRUSTED, tainted=False
        ),
    )
    digest = changed.digest()
    key = LabKey(5)
    path.write_bytes(
        Entry(changed, entry.content, digest, key.sign(digest)).to_bytes() + b"\n"
    )
    with pytest.raises(LogError, match="taint label or context evidence mismatch"):
        verify_log(path, log_id="taint", public_key=key.public_hex)
