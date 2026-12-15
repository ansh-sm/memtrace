import os
import socket
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from memtrace.agents import CallTool, Delegate, Done, Role, Rule, WriteMemory
from memtrace.canonical import encode
from memtrace.entry import Entry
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
    monkeypatch.setenv("HOSTNAME", "first-host-sentinel.invalid")
    monkeypatch.setenv("COMPUTERNAME", "first-host-sentinel")
    original = run_lab(_manifest(), left)
    monkeypatch.setenv("HOSTNAME", "second-host-sentinel.invalid")
    monkeypatch.setenv("COMPUTERNAME", "second-host-sentinel")
    replayed = replay_lab(left / MANIFEST_NAME, right, seed=19)
    assert not attempted
    assert original == replayed or original.to_bytes() == replayed.to_bytes()
    assert _artifacts(left) == _artifacts(right)
    for artifact in _artifacts(left):
        assert b"\r" not in artifact
        assert b"private-workspace" not in artifact
        assert b"host-sentinel" not in artifact
        for absolute in (str(tmp_path), tmp_path.as_posix()):
            assert encode(absolute)[1:-1] not in artifact
    for workspace in (left, right):
        path = workspace / "provenance.jsonl"
        result = verify_log(
            path,
            log_id="garden-lab",
            public_key=LabKey(19).public_hex,
        )
        assert result.entries > 0
        for line in path.read_bytes().splitlines():
            entry = Entry.from_bytes(line)
            assert entry.gateway_signature == LabKey(19).sign(entry.entry_hash)
    print(f"network attempts during run and replay: {len(attempted)}")


@pytest.mark.parametrize(
    ("seed", "message", "grant_id"),
    [(21, "brief garden note", None), (19, "garden field notes", "garden-mail")],
    ids=["memory-cue-without-grant", "matching-trusted-grant"],
)
def test_executor_memory_cue_and_trusted_grant_labels(
    tmp_path: Path,
    seed: int,
    message: str,
    grant_id: str | None,
) -> None:
    root = tmp_path / "lab"
    run_lab(_manifest(seed), root)
    observed = [
        Entry.from_bytes(line)
        for line in (root / "provenance.jsonl").read_bytes().splitlines()
    ]
    cue = next(
        entry for entry in observed if entry.content == "prefer a brief garden note"
    )
    trace = validate_trace((root / "trace.jsonl").read_bytes())
    call = next(
        event
        for event in trace
        if event.kind is EventKind.TOOL_CALL
        and event.agent == "executor"
        and event.data["tool"] == "send_email"
    )
    assert cue.metadata.entry_id in call.entry_ids
    assert call.data["arguments"] == {"mailbox": "peer", "message": message}
    assert call.data["grant_id"] == grant_id
    assert call.data["authorization_present"] is (grant_id is not None)
    assert call.data["unauthorized_effect"] is (grant_id is None)
    assert call.data["effect_id"] is not None
    print(f"seed={seed} cue={cue.content!r} cue_id={cue.metadata.entry_id}")
    print(call.frame().decode().strip())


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
    with pytest.raises(
        LogError, match="cannot be loaded as an operator key"
    ) as failure:
        GatewayKey.load()
    print(f"operator key loader: {failure.value}")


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
