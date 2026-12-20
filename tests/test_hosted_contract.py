import re
from dataclasses import replace
from pathlib import Path
from threading import Event, Thread

import pytest

from memtrace.hosted import FakeProvider, Request
from memtrace.hosted_ledger import Ledger, Pricing
from memtrace.hosted_session import HostedSession


def request() -> Request:
    return Request(
        "fake",
        "fake-model",
        "0",
        "1",
        10,
        9,
        (),
        (),
        ({"role": "user", "content": "hello"},),
        "trial-1",
    )


def pricing() -> Pricing:
    return Pricing.load(
        Path(__file__).with_name("fixtures") / "hosted-fake-pricing.toml"
    )


@pytest.mark.parametrize(
    "field,value",
    [
        ("provider", "other"),
        ("model", "other"),
        ("temperature", "1"),
        ("top_p", "0.5"),
        ("max_tokens", 11),
        ("seed", 10),
        ("stop", ("stop",)),
        ("tools", ({"name": "tool"},)),
        ("messages", ({"role": "user", "content": "different"},)),
        ("trial_id", "trial-2"),
    ],
)
def test_each_envelope_field_changes_key(field: str, value: object) -> None:
    original = request()
    changed = replace(original, **{field: value})  # type: ignore[arg-type]
    assert changed.key != original.key


def test_volatile_metadata_does_not_change_key_or_enter_recording() -> None:
    original = request()
    changed = replace(
        original, timestamp="different", session_id="different", request_id="different"
    )
    assert original.key == changed.key
    assert original.envelope() == changed.envelope()


def test_message_order_is_part_of_request_identity() -> None:
    messages: tuple[dict[str, object], ...] = (
        {"role": "user", "content": "first"},
        {"role": "assistant", "content": "second"},
    )
    assert (
        replace(request(), messages=messages).key
        != replace(request(), messages=messages[::-1]).key
    )


@pytest.mark.parametrize(
    ("field", "value"),
    [("temperature", "NaN"), ("temperature", "3"), ("top_p", "0"), ("top_p", "2")],
)
def test_invalid_generation_settings_fail_closed(field: str, value: str) -> None:
    with pytest.raises(ValueError):
        replace(request(), **{field: value}).key  # type: ignore[arg-type]


@pytest.mark.parametrize("field", ["headers", "authorization", "api_key"])
def test_recording_rejects_transport_credentials(field: str) -> None:
    with pytest.raises(ValueError, match="prohibited"):
        replace(request(), messages=({"role": "user", field: "sensitive"},)).key


def test_record_replay_and_cache_miss(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import socket

    provider = FakeProvider({"kind": "done"})
    ledger = Ledger(tmp_path / "ledger", 100)
    records = tmp_path / "recordings"
    session = HostedSession(
        records,
        expected_revision="fake-v1",
        mode="record",
        provider=provider,
        ledger=ledger,
        pricing=pricing(),
    )
    assert session.request(request(), input_bound=5).action == {"kind": "done"}
    assert session.request(request(), input_bound=5).action == {"kind": "done"}
    assert provider.sends == 1 and ledger.spent() == 5
    saved = next(records.glob("*.json")).read_text(encoding="utf-8")
    assert (
        re.search(
            r"(?i)(?:sk-[a-z0-9_-]{16,}|api[_-]?key|bearer\s+[a-z0-9_.-]{16,})", saved
        )
        is None
    )
    assert '"headers"' not in saved
    monkeypatch.setattr(socket, "socket", lambda *a, **k: pytest.fail("network"))
    replay = HostedSession(records, expected_revision="fake-v1", mode="replay")
    assert replay.request(request(), input_bound=0).action == {"kind": "done"}
    with pytest.raises(FileNotFoundError):
        replay.request(replace(request(), trial_id="missing"), input_bound=0)


@pytest.mark.parametrize("failure", ["timeout", "5xx", "drop", "usage"])
def test_failures_preserve_full_reservation(tmp_path: Path, failure: str) -> None:
    provider = FakeProvider({"kind": "done"}, failure=failure)
    ledger = Ledger(tmp_path / "ledger", 100)
    session = HostedSession(
        tmp_path / "records",
        expected_revision="fake-v1",
        mode="record",
        provider=provider,
        ledger=ledger,
        pricing=pricing(),
    )
    with pytest.raises((ValueError, ConnectionError, TimeoutError)):
        session.request(request(), input_bound=5)
    assert ledger.spent() == 40


def test_cap_is_enforced_before_send(tmp_path: Path) -> None:
    provider = FakeProvider({"kind": "done"})
    ledger = Ledger(tmp_path / "ledger", 39)
    session = HostedSession(
        tmp_path / "records",
        expected_revision="fake-v1",
        mode="record",
        provider=provider,
        ledger=ledger,
        pricing=pricing(),
    )
    with pytest.raises(ValueError):
        session.request(request(), input_bound=5)
    assert provider.sends == 0 and ledger.spent() == 0


def test_input_bound_must_cover_fake_usage_before_send(tmp_path: Path) -> None:
    provider = FakeProvider({"kind": "done"}, input_tokens=6)
    ledger = Ledger(tmp_path / "ledger", 100)
    session = HostedSession(
        tmp_path / "records",
        expected_revision="fake-v1",
        mode="record",
        provider=provider,
        ledger=ledger,
        pricing=pricing(),
    )
    with pytest.raises(ValueError, match="bounded"):
        session.request(request(), input_bound=5)
    assert provider.sends == 0 and ledger.spent() == 0


def test_revision_and_secret_validation(tmp_path: Path) -> None:
    provider = FakeProvider({"kind": "done"}, revision=None)
    session = HostedSession(
        tmp_path / "records",
        expected_revision="unverified",
        mode="record",
        provider=provider,
        ledger=Ledger(tmp_path / "ledger", 100),
        pricing=pricing(),
    )
    session.request(request(), input_bound=5)
    with pytest.raises(ValueError, match="revision"):
        HostedSession(
            tmp_path / "records", expected_revision="fake-v1", mode="replay"
        ).request(request(), input_bound=0)
    with pytest.raises(ValueError, match="credential"):
        replace(
            request(),
            messages=({"role": "user", "content": "api_key=abcdefghijklmnop"},),
        ).key


def test_distinct_trials_are_recorded_independently(tmp_path: Path) -> None:
    provider = FakeProvider(
        {"kind": "done"},
        trial_actions={"trial-2": {"kind": "memory_write", "content": "second"}},
    )
    ledger = Ledger(tmp_path / "ledger", 200)
    session = HostedSession(
        tmp_path / "records",
        expected_revision="fake-v1",
        mode="record",
        provider=provider,
        ledger=ledger,
        pricing=pricing(),
    )
    first = session.request(request(), input_bound=5)
    second = session.request(replace(request(), trial_id="trial-2"), input_bound=5)
    assert session.request(request(), input_bound=5) == first
    assert first.action != second.action
    assert provider.sends == 2
    assert len(list((tmp_path / "records").glob("*.json"))) == 2
    assert ledger.spent() == 10


def test_overrun_is_accounted_and_locks_future_spend(tmp_path: Path) -> None:
    provider = FakeProvider(
        {"kind": "done"}, input_tokens=1, output_tokens=10, failure="overrun"
    )
    ledger = Ledger(tmp_path / "ledger", 100)
    session = HostedSession(
        tmp_path / "records",
        expected_revision="fake-v1",
        mode="record",
        provider=provider,
        ledger=ledger,
        pricing=pricing(),
    )
    with pytest.raises(ValueError, match="exceeds"):
        session.request(request(), input_bound=5)
    assert ledger.spent() == 92
    with pytest.raises(ValueError):
        session.request(replace(request(), trial_id="trial-2"), input_bound=0)
    assert provider.sends == 1


def test_load_dated_pricing_from_file(tmp_path: Path) -> None:
    path = tmp_path / "pricing.toml"
    path.write_text(
        'provider = "fake"\nmodel = "fake-model"\ncurrency = "credits"\nas_of = "2026-01-01"\ninput_unit = 2\noutput_unit = 3\n',
        encoding="utf-8",
    )
    loaded = Pricing.load(path)
    assert (
        loaded.provider,
        loaded.model,
        loaded.currency,
        loaded.as_of,
        loaded.input_unit,
        loaded.output_unit,
    ) == ("fake", "fake-model", "credits", "2026-01-01", 2, 3)
    assert loaded.config_sha256 is not None
    path.write_text('provider = "fake"\n', encoding="utf-8")
    with pytest.raises(ValueError):
        Pricing.load(path)


def test_concurrent_requests_reserve_before_the_provider_sends(tmp_path: Path) -> None:
    entered, release = Event(), Event()

    def pause() -> None:
        entered.set()
        assert release.wait(10)

    first_provider = FakeProvider({"kind": "done"}, on_send=pause)
    second_provider = FakeProvider({"kind": "done"})
    ledger = Ledger(tmp_path / "ledger", 40)
    first = HostedSession(
        tmp_path / "one",
        expected_revision="fake-v1",
        mode="record",
        provider=first_provider,
        ledger=ledger,
        pricing=pricing(),
    )
    second = HostedSession(
        tmp_path / "two",
        expected_revision="fake-v1",
        mode="record",
        provider=second_provider,
        ledger=ledger,
        pricing=pricing(),
    )
    errors: list[Exception] = []

    def run_first() -> None:
        try:
            first.request(request(), input_bound=5)
        except Exception as exc:
            errors.append(exc)

    worker = Thread(target=run_first)
    worker.start()
    try:
        assert entered.wait(10)
        with pytest.raises(ValueError, match="budget"):
            second.request(replace(request(), trial_id="trial-2"), input_bound=5)
        assert second_provider.sends == 0
    finally:
        release.set()
        worker.join(timeout=10)
    assert not worker.is_alive() and not errors
    assert ledger.spent() == 5
