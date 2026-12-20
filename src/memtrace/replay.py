"""Run and replay a self-contained scripted lab manifest."""

import hashlib
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from random import Random

from memtrace.agents import HostedAgent, ScriptedAgent
from memtrace.canonical import encode
from memtrace.dense import configured_minilm
from memtrace.dispatch import ToolDispatcher
from memtrace.entry import Entry
from memtrace.gateway import MemoryGateway
from memtrace.hosted_ledger import Ledger
from memtrace.hosted_session import HostedSession
from memtrace.lab_index import LabEmbedding, LabIndex
from memtrace.lab_manifest import MANIFEST_NAME, MAX_MANIFEST_BYTES, RunManifest, sha256
from memtrace.mock_tools import MockTools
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
    hosted_session: HostedSession | None = None,
) -> RunManifest:
    # Normalize and validate the full input before creating any output.
    manifest = RunManifest.from_bytes(manifest.to_bytes())
    destination = destination.resolve()
    if destination.is_relative_to(default_key_path().resolve().parent):
        raise ValueError("lab workspace must be outside the operator key directory")
    config = manifest.config
    hosted = manifest.hosted
    if (hosted is None) != (hosted_session is None):
        raise ValueError("hosted manifest and session must be supplied together")
    if hosted is not None and hosted_session is not None:
        manifest = replace(manifest, hosted_mode=hosted_session.mode)
        if hosted_session.expected_revision != hosted.expected_revision:
            raise ValueError("hosted session revision differs from manifest")
        if hosted_session.mode == "record":
            ledger, pricing = hosted_session.ledger, hosted_session.pricing
            if (
                ledger is None
                or pricing is None
                or (ledger.cap, ledger.currency, pricing.provider, pricing.model)
                != (hosted.cap, hosted.currency, hosted.provider, hosted.model)
            ):
                raise ValueError("hosted session budget or model differs from manifest")
            if hosted_session.directory.resolve() != (
                destination / "recordings"
            ) or ledger.path.resolve() != (destination / "ledger.jsonl"):
                raise ValueError(
                    "recordings and ledger must use manifest-relative paths"
                )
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
    if hosted is not None and hosted_session is not None:
        profiles = {
            role: Profile(
                HostedAgent(
                    hosted_session,
                    provider=hosted.provider,
                    model=hosted.model,
                    trial_id=f"{manifest.run_id}-{role.value}",
                    seed=manifest.seed,
                    max_tokens=hosted.max_tokens,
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
                config.policy.policy(),
                config.policy.mode,
                config.grants,
                config.policy.constraints,
                backend="scripted" if hosted is None else "hosted_fake",
                model=None if hosted is None else hosted.model,
            )
        )
        result = run_workflow(
            gateway,
            TraceWriter(
                manifest.run_id,
                config.max_trace_bytes,
                backend="scripted" if hosted is None else "hosted_fake",
                model=None if hosted is None else hosted.model,
            ),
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
    if (
        hosted is not None
        and hosted_session is not None
        and hosted_session.mode == "replay"
    ):
        recordings = destination / "recordings"
        recordings.mkdir()
        for cache_key, recording in sorted(hosted_session.used_recordings.items()):
            (recordings / f"{cache_key}.json").write_bytes(recording)
        source_ledger = hosted_session.directory.parent / "ledger.jsonl"
        Ledger(source_ledger, hosted.cap, currency=hosted.currency).spent()
        (destination / "ledger.jsonl").write_bytes(source_ledger.read_bytes())
    finished = replace(manifest, reason=result.reason, artifacts=artifacts)
    (destination / "canary.jsonl").write_bytes(result.canaries)
    (destination / "trace.jsonl").write_bytes(result.trace)
    (destination / MANIFEST_NAME).write_bytes(finished.to_bytes())
    if result.intake_entry is not None and on_intake is not None:
        on_intake(result.intake_entry)
    return finished


def replay_lab(
    source_manifest: Path,
    destination: Path,
    *,
    seed: int | None = None,
    hosted_session: HostedSession | None = None,
) -> RunManifest:
    with source_manifest.open("rb") as stream:
        manifest = RunManifest.from_bytes(stream.read(MAX_MANIFEST_BYTES + 1))
    if seed is not None and seed != manifest.seed:
        raise ValueError("replay seed must match the run manifest")
    if manifest.hosted is not None:
        if hosted_session is None or hosted_session.mode != "replay":
            raise ValueError("hosted replay requires a replay-only session")
        if hosted_session.directory.resolve() != (
            source_manifest.resolve().parent / "recordings"
        ):
            raise ValueError("hosted recording path differs from manifest")
    return run_lab(manifest, destination, hosted_session=hosted_session)
