from dataclasses import replace
from pathlib import Path
from typing import cast

import pytest
from test_taint import _gateway

from memtrace.entry import Entry, RecordKind, SourceType, content_digest
from memtrace.gateway import TopicAllowlist
from memtrace.log import LogError
from memtrace.signing import LabKey
from memtrace.verify import verify_log


def test_closed_validator_and_content_bound_operator_approval(tmp_path: Path) -> None:
    class ModelValidator:
        def validate(self, content: str) -> bool:
            pytest.fail("model callback must never be executed")

    with _gateway(tmp_path / "log.jsonl") as gateway:
        user = gateway.bind_ingress(
            SourceType.USER, writer_agent="user", session_id="s"
        )
        topic = user.write("topic=fern")
        arbitrary = user.write("review note")
        with pytest.raises(ValueError, match="deterministic"):
            gateway.declassify(
                topic.metadata.entry_id, cast(TopicAllowlist, ModelValidator())
            )
        with pytest.raises(ValueError, match="allowlist"):
            gateway.declassify(arbitrary.metadata.entry_id, TopicAllowlist())
        out = gateway.declassify(topic.metadata.entry_id, TopicAllowlist())
        approval = gateway.bind_declassification_operator()
        with pytest.raises(ValueError, match="content hash"):
            approval.approve(arbitrary.metadata.entry_id, topic.metadata.content_hash)
        approved = approval.approve(
            arbitrary.metadata.entry_id, arbitrary.metadata.content_hash
        )
        for record, parent in ((out, topic), (approved, arbitrary)):
            tracking = record.metadata.tracking
            assert tracking is not None and tracking.kind is RecordKind.DECLASSIFICATION
            assert not tracking.tainted and tracking.declassification is not None
            assert tracking.declassification.input_hash == parent.metadata.content_hash
            assert record.metadata.parent_entry_ids == (parent.metadata.entry_id,)
            assert (
                parent.metadata.tracking is not None
                and parent.metadata.tracking.tainted
            )


def test_verify_rejects_edited_declassified_content_even_if_chain_resigned(
    tmp_path: Path,
) -> None:
    path = tmp_path / "log.jsonl"
    key = LabKey(5)
    with _gateway(path) as gateway:
        source = gateway.bind_ingress(
            SourceType.USER, writer_agent="user", session_id="s"
        ).write("topic=fern")
        approved = gateway.declassify(source.metadata.entry_id, TopicAllowlist())
    assert verify_log(path, log_id="taint", public_key=key.public_hex).entries == 2
    changed = "topic=sage"
    new_meta = replace(source.metadata, content_hash=content_digest(changed))
    revised = Entry(new_meta, changed, new_meta.digest(), key.sign(new_meta.digest()))
    new_approval = replace(
        approved.metadata,
        prev_hash=revised.entry_hash,
        content_hash=content_digest(changed),
    )
    stale = Entry(
        new_approval, changed, new_approval.digest(), key.sign(new_approval.digest())
    )
    path.write_bytes(revised.to_bytes() + b"\n" + stale.to_bytes() + b"\n")
    with pytest.raises(LogError, match="approved content hash"):
        verify_log(path, log_id="taint", public_key=key.public_hex)
