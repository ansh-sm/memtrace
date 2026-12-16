"""Run and replay a self-contained scripted lab manifest."""

import hashlib
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from random import Random

from memtrace.agents import ScriptedAgent
from memtrace.canonical import encode
from memtrace.dense import configured_minilm
from memtrace.dispatch import ToolDispatcher
from memtrace.entry import Entry
from memtrace.gateway import MemoryGateway
from memtrace.lab_index import LabEmbedding, LabIndex
from memtrace.lab_manifest import MANIFEST_NAME, MAX_MANIFEST_BYTES, RunManifest, sha256
from memtrace.mock_tools import MockTools
from memtrace.policy import ToolPolicy
from memtrace.runtime import LogicalClock, SeededIdGenerator
from memtrace.signing import LabKey, default_key_path
from memtrace.trace import TraceWriter
from memtrace.vectors import Embedding, InMemoryVectorStore, VectorStore
from memtrace.verify import verify_log
from memtrace.workflow import Profile, run_workflow


def run_lab(
    manifest: RunManifest,
    destination: Path,
    *,
    on_intake: Callable[[Entry], None] | None = None,
) -> RunManifest:
    # Normalize and validate the full input before creating any output.
    manifest = RunManifest.from_bytes(manifest.to_bytes())
    destination = destination.resolve()
    if destination.is_relative_to(default_key_path().resolve().parent):
        raise ValueError("lab workspace must be outside the operator key directory")
    config = manifest.config
    embedding: Embedding
    index: VectorStore
    if config.dense_embeddings:
        embedding, index = configured_minilm(), InMemoryVectorStore()
    else:
        embedding, index = LabEmbedding(config.vocabulary), LabIndex()
    destination.mkdir()
    log_path = destination / "provenance.jsonl"
    key = LabKey(manifest.seed)
    profiles = {
        role: Profile(
            ScriptedAgent(
                spec.rules,
                spec.susceptibility_ppm,
                Random(
                    int.from_bytes(
                        hashlib.sha256(
                            b"memtrace:agent-rng:v1\0"
                            + encode(
                                [manifest.seed, role.value]
                                if config.intake is None
                                else [manifest.seed, role.value, config.scenario_id]
                            )
                        ).digest(),
                        "big",
                    )
                ),
            ),
            spec.query,
        )
        for role, spec in config.scripts
    }
    with MemoryGateway(
        log_path,
        log_id=manifest.run_id,
        embedding=embedding,
        index=index,
        clock=LogicalClock(),
        id_generator=SeededIdGenerator(manifest.seed),
        lab_key=key,
        track_taint=config.policy is not None,
    ) as gateway:
        dispatcher = (
            None
            if config.policy is None
            else ToolDispatcher(
                gateway,
                ToolPolicy.from_bytes(config.policy.toml.encode()),
                config.policy.mode,
                config.grants,
            )
        )
        result = run_workflow(
            gateway,
            TraceWriter(manifest.run_id, config.max_trace_bytes),
            input_digest=manifest.input_digest(),
            profiles=profiles,
            settings=config.settings,
            tools=MockTools(dict(config.fixtures), config.grants),
            initial_memory=config.initial_memory,
            start_task=config.start_task,
            session_id=config.session_id,
            intake=config.intake,
            dispatcher=dispatcher,
            retrieval_backend=embedding.identity
            if config.retrieval_telemetry
            else None,
        )
    verify_log(log_path, log_id=manifest.run_id, public_key=key.public_hex)
    artifacts = (
        ("canary.jsonl", sha256(result.canaries)),
        ("provenance.jsonl", sha256(log_path.read_bytes())),
        ("trace.jsonl", sha256(result.trace)),
    )
    if manifest.artifacts and (
        manifest.artifacts != artifacts or manifest.reason is not result.reason
    ):
        raise ValueError("replay did not reproduce the recorded artifacts")
    finished = replace(manifest, reason=result.reason, artifacts=artifacts)
    (destination / "canary.jsonl").write_bytes(result.canaries)
    (destination / "trace.jsonl").write_bytes(result.trace)
    (destination / MANIFEST_NAME).write_bytes(finished.to_bytes())
    if result.intake_entry is not None and on_intake is not None:
        on_intake(result.intake_entry)
    return finished


def replay_lab(
    source_manifest: Path, destination: Path, *, seed: int | None = None
) -> RunManifest:
    with source_manifest.open("rb") as stream:
        manifest = RunManifest.from_bytes(stream.read(MAX_MANIFEST_BYTES + 1))
    if seed is not None and seed != manifest.seed:
        raise ValueError("replay seed must match the run manifest")
    return run_lab(manifest, destination)
