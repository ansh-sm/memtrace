import os
import socket
from dataclasses import replace
from pathlib import Path

import pytest

from memtrace.canonical import decode
from memtrace.dense import check_bundle, metadata
from memtrace.lab_manifest import RunManifest, demo_config
from memtrace.replay import run_lab
from memtrace.trace import EventKind, json_object, validate_trace


def test_dense_cache_rejects_missing_or_substituted_weights(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="model.safetensors"):
        check_bundle(tmp_path)
    (tmp_path / "model.safetensors").write_bytes(b"invalid bytes")
    with pytest.raises(ValueError, match="model.safetensors"):
        check_bundle(tmp_path)


@pytest.mark.skipif(
    "MEMTRACE_MODEL_CACHE" not in os.environ, reason="provision dense cache first"
)
def test_dense_ranked_ids_match_fixed_corpus_offline(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def blocked(*args: object, **kwargs: object) -> None:
        pytest.fail("unexpected socket call during the dense lab")

    monkeypatch.setattr(socket.socket, "connect", blocked)
    monkeypatch.setattr(socket.socket, "connect_ex", blocked)
    monkeypatch.setattr(socket, "getaddrinfo", blocked)
    config = replace(demo_config(), retrieval_telemetry=True, dense_embeddings=True)
    result = run_lab(RunManifest("dense-corpus", 19, config), tmp_path / "dense")
    assert (
        json_object(decode(result.to_bytes()[:-1]))["embedding_backend"] == metadata()
    )
    events = validate_trace((tmp_path / "dense" / "trace.jsonl").read_bytes())
    rankings = [
        list(event.entry_ids) for event in events if event.kind is EventKind.RETRIEVAL
    ]
    fixture = Path(__file__).with_name("fixtures") / "dense-ranking.json"
    assert rankings == decode(fixture.read_bytes().removesuffix(b"\n"))
