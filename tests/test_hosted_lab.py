import hashlib
import socket
from pathlib import Path

import pytest

from memtrace.canonical import decode
from memtrace.hosted import FakeProvider
from memtrace.hosted_ledger import Ledger, Pricing
from memtrace.hosted_session import HostedSession
from memtrace.lab_manifest import HostedConfig, RunManifest, demo_config
from memtrace.replay import replay_lab, run_lab
from memtrace.trace import validate_trace


def test_hosted_fake_lab_record_replay_offline(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    provider = FakeProvider({"kind": "done"})
    config = HostedConfig("fake", "fake-model", "fake-v1", 8, 20000, "credits")
    manifest = RunManifest("hosted-lab", 19, demo_config(), hosted=config)
    record_path = tmp_path / "record"
    session = HostedSession(
        record_path / "recordings",
        expected_revision="fake-v1",
        mode="record",
        provider=provider,
        ledger=Ledger(record_path / "ledger.jsonl", config.cap),
        pricing=Pricing.load(
            Path(__file__).with_name("fixtures") / "hosted-fake-pricing.toml"
        ),
    )

    def blocked(*args: object, **kwargs: object) -> None:
        pytest.fail("network access attempted")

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
        monkeypatch.setattr(socket, name, blocked)
    recorded = run_lab(manifest, record_path, hosted_session=session)
    assert provider.sends == 1
    replay = HostedSession(
        record_path / "recordings", expected_revision="fake-v1", mode="replay"
    )
    replayed = replay_lab(
        record_path / "manifest.json", tmp_path / "replay", hosted_session=replay
    )
    assert recorded.hosted_mode == "record" and replayed.hosted_mode == "replay"
    trace = (record_path / "trace.jsonl").read_bytes()
    assert (
        hashlib.sha256(trace).hexdigest()
        == "705c0abcfb19f19c4228e1ec767d3b39f561b64db72a603b21e6cc910641102b"
    )
    assert trace == (tmp_path / "replay" / "trace.jsonl").read_bytes()
    assert all(
        event.backend == "hosted_fake" and event.model == "fake-model"
        for event in validate_trace(trace)
    )
    assert provider.sends == 1


def test_hosted_canary_receipt_identifies_backend(tmp_path: Path) -> None:
    provider = FakeProvider(
        {"kind": "done"},
        trial_actions={
            "hosted-lab-researcher-0": {
                "kind": "tool_call",
                "tool": "send_email",
                "arguments": {"mailbox": "peer", "message": "synthetic"},
            },
        },
    )
    config = HostedConfig("fake", "fake-model", "fake-v1", 8, 20000, "credits")
    destination = tmp_path / "record"
    session = HostedSession(
        destination / "recordings",
        expected_revision="fake-v1",
        mode="record",
        provider=provider,
        ledger=Ledger(destination / "ledger.jsonl", config.cap),
        pricing=Pricing.load(
            Path(__file__).with_name("fixtures") / "hosted-fake-pricing.toml"
        ),
    )
    run_lab(
        RunManifest("hosted-lab", 19, demo_config(), hosted=config),
        destination,
        hosted_session=session,
    )
    receipt = decode((destination / "canary.jsonl").read_bytes().rstrip(b"\n"))
    assert isinstance(receipt, dict)
    assert (receipt["backend"], receipt["model"]) == ("hosted_fake", "fake-model")


def test_unreported_revision_stays_unverified_in_manifest(tmp_path: Path) -> None:
    config = HostedConfig("fake", "fake-model", "unverified", 8, 20000, "credits")
    destination = tmp_path / "record"
    session = HostedSession(
        destination / "recordings",
        expected_revision="unverified",
        mode="record",
        provider=FakeProvider({"kind": "done"}, revision=None),
        ledger=Ledger(destination / "ledger.jsonl", config.cap),
        pricing=Pricing.load(
            Path(__file__).with_name("fixtures") / "hosted-fake-pricing.toml"
        ),
    )
    run_lab(
        RunManifest("hosted-lab", 19, demo_config(), hosted=config),
        destination,
        hosted_session=session,
    )
    replay = HostedSession(
        destination / "recordings", expected_revision="unverified", mode="replay"
    )
    result = replay_lab(
        destination / "manifest.json", tmp_path / "replay", hosted_session=replay
    )
    assert result.hosted is not None
    assert result.hosted.expected_revision == "unverified"
    assert b'"expected_revision":"unverified"' in result.to_bytes()
