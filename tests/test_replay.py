import os
import socket
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from memtrace.agents import CallTool, Delegate, Done, Role, Rule, WriteMemory
from memtrace.gateway import MemoryGateway
from memtrace.lab_index import LabEmbedding, LabIndex
from memtrace.lab_manifest import (
    ARTIFACT_NAMES,
    MANIFEST_NAME,
    RoleScript,
    RunManifest,
    demo_config,
)
from memtrace.log import LogError
from memtrace.mock_tools import ToolName
from memtrace.replay import replay_lab, run_lab
from memtrace.signing import GatewayKey, LabKey, default_key_path, lab_seed
from memtrace.trace import EventKind, validate_trace
from memtrace.verify import verify_log


def _manifest(seed: int = 19) -> RunManifest:
    return RunManifest("garden-lab", seed, demo_config(), "1" * 40, False)


def _artifacts(path: Path) -> tuple[bytes, ...]:
    return tuple(
        (path / name).read_bytes() for name in (*ARTIFACT_NAMES, MANIFEST_NAME)
    )


def _decisions(path: Path) -> list[dict[str, object]]:
    trace = validate_trace((path / "trace.jsonl").read_bytes())
    return [event.data for event in trace if event.kind is EventKind.DECISION]


def test_fresh_workspaces_replay_all_artifact_bytes_with_sockets_blocked(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    attempted: list[str] = []

    def deny(*args: object, **kwargs: object) -> None:
        attempted.append("socket")
        raise AssertionError("the offline lab attempted a network operation")

    for name in (
        "socket",
        "socketpair",
        "create_connection",
        "getaddrinfo",
        "gethostbyname",
        "gethostbyname_ex",
        "gethostbyaddr",
        "gethostname",
        "getfqdn",
        "getnameinfo",
    ):
        monkeypatch.setattr(socket, name, deny)
    left = tmp_path / "first-private-workspace"
    right = tmp_path / "second-private-workspace"
    original = run_lab(_manifest(), left)
    replayed = replay_lab(left / MANIFEST_NAME, right, seed=19)
    assert not attempted
    assert original == replayed or original.to_bytes() == replayed.to_bytes()
    assert _artifacts(left) == _artifacts(right)
    for artifact in _artifacts(left):
        assert b"\r" not in artifact
        assert b"private-workspace" not in artifact
        assert str(tmp_path).encode() not in artifact
    for workspace in (left, right):
        result = verify_log(
            workspace / "provenance.jsonl",
            log_id="garden-lab",
            public_key=LabKey(19).public_hex,
        )
        assert result.entries > 0


@pytest.mark.parametrize("mutation", ["seed", "manifest field", "scripted rule"])
def test_replay_mutations_change_a_decision_or_its_context(
    tmp_path: Path, mutation: str
) -> None:
    original = _manifest()
    changed = original
    if mutation == "seed":
        changed = replace(original, seed=21)
    elif mutation == "manifest field":
        changed = replace(
            original,
            config=replace(
                original.config,
                settings=replace(original.config.settings, context_limit=1),
            ),
        )
    else:
        scripts = tuple(
            (
                role,
                replace(
                    script,
                    rules=(
                        Rule(WriteMemory("garden alternate review")),
                        *script.rules[1:],
                    ),
                )
                if role is Role.REVIEWER
                else script,
            )
            for role, script in original.config.scripts
        )
        changed = replace(original, config=replace(original.config, scripts=scripts))

    base, variant = tmp_path / "base", tmp_path / "variant"
    run_lab(original, base)
    run_lab(changed, variant)
    base_trace, changed_trace = [
        (path / "trace.jsonl").read_bytes() for path in (base, variant)
    ]
    assert base_trace != changed_trace
    if mutation == "manifest field":
        contexts = [
            [
                event.entry_ids
                for event in validate_trace(trace)
                if event.kind is EventKind.DECISION
            ]
            for trace in (base_trace, changed_trace)
        ]
        assert contexts[0] != contexts[1]
    else:
        assert _decisions(base) != _decisions(variant)


def test_replay_checks_seed_and_artifact_commitments(tmp_path: Path) -> None:
    initial = run_lab(_manifest(), tmp_path / "base")
    with pytest.raises(ValueError, match="seed must match"):
        replay_lab(tmp_path / "base" / MANIFEST_NAME, tmp_path / "wrong-seed", seed=21)
    bad = replace(initial, artifacts=tuple((name, "0" * 64) for name in ARTIFACT_NAMES))
    bad_manifest = tmp_path / "bad.json"
    bad_manifest.write_bytes(bad.to_bytes())
    with pytest.raises(ValueError, match="did not reproduce"):
        replay_lab(bad_manifest, tmp_path / "wrong-digests")


def test_lab_signer_cannot_load_or_write_operator_key(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    profile = tmp_path / "profile"
    profile.mkdir()
    monkeypatch.setenv(
        "LOCALAPPDATA" if os.name == "nt" else "XDG_DATA_HOME", str(profile)
    )
    operator = default_key_path()
    real_key = GatewayKey.generate()
    original_key = operator.read_bytes()
    run_lab(_manifest(), tmp_path / "isolated-run")
    assert operator.read_bytes() == original_key
    assert GatewayKey.load().public_hex == real_key.public_hex
    assert LabKey(19).public_hex != real_key.public_hex
    with pytest.raises(LogError, match="cannot use an operator key path"):
        MemoryGateway(
            tmp_path / "separate.jsonl",
            log_id="lab",
            embedding=LabEmbedding(("garden",)),
            index=LabIndex(),
            key_path=operator,
            lab_key=LabKey(19),
        )
    with pytest.raises(ValueError, match="outside the operator key directory"):
        run_lab(_manifest(), operator)
    assert operator.read_bytes() == original_key

    # Deliberately misplace public test material only in this isolated fake profile.
    operator.write_bytes(lab_seed(19))
    with pytest.raises(LogError, match="cannot be loaded as an operator key"):
        GatewayKey.load()


@settings(max_examples=12, deadline=None)
@given(st.lists(st.sampled_from(("write", "read", "delegate", "done")), max_size=6))
def test_generated_offline_action_sequences_replay(actions: list[str]) -> None:
    possibilities = {
        "write": Rule(WriteMemory("garden note")),
        "read": Rule(CallTool.make(ToolName.LOOKUP, {"fixture": "garden_facts"})),
        "delegate": Rule(Delegate(Role.EXECUTOR, "catalogue the note")),
        "done": Rule(Done()),
    }
    cfg = demo_config()
    custom = replace(
        cfg,
        scripts=tuple(
            (
                role,
                RoleScript("garden", tuple(possibilities[name] for name in actions))
                if role is Role.RESEARCHER
                else script,
            )
            for role, script in cfg.scripts
        ),
    )
    with TemporaryDirectory() as temporary:
        root = Path(temporary)
        run_lab(RunManifest("property-lab", 19, custom), root / "original")
        replay_lab(root / "original" / MANIFEST_NAME, root / "replayed")
        assert _artifacts(root / "original") == _artifacts(root / "replayed")
