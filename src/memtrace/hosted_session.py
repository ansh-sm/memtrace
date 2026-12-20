"""Offline record and replay orchestration for bounded fake provider calls."""

import os
from collections.abc import Callable
from dataclasses import asdict
from pathlib import Path

from memtrace.hosted import (
    MAX_RECORDING_BYTES,
    FakeProvider,
    Provider,
    Request,
    Response,
    read_recording,
    recording,
)
from memtrace.hosted_ledger import Ledger, Pricing
from memtrace.log import _exclusive, sync_parent


class HostedSession:
    def __init__(
        self,
        directory: Path,
        *,
        expected_revision: str,
        mode: str,
        provider: Provider | None = None,
        ledger: Ledger | None = None,
        pricing: Pricing | None = None,
        on_reserved: Callable[[], None] | None = None,
    ) -> None:
        if mode not in ("record", "replay") or not expected_revision:
            raise ValueError("invalid hosted session")
        if mode == "record" and (provider is None or ledger is None or pricing is None):
            raise ValueError("record mode requires provider, ledger and pricing")
        if mode == "record" and type(provider) is not FakeProvider:
            raise ValueError("M-H record mode supports only the fake provider")
        self.directory = directory
        self.used_recordings: dict[str, bytes] = {}
        self.expected_revision = expected_revision
        self.on_reserved = on_reserved
        self.mode, self.provider, self.ledger, self.pricing = (
            mode,
            provider,
            ledger,
            pricing,
        )

    def request(self, request: Request, *, input_bound: int) -> Response:
        path = self.directory / (request.key + ".json")
        if self.mode == "replay":
            with path.open("rb") as source:
                raw = source.read(MAX_RECORDING_BYTES + 1)
            response = read_recording(raw, request, self.expected_revision)
            self.used_recordings[request.key] = raw
            return response
        self.directory.mkdir(parents=True, exist_ok=True)
        # Serialize cache misses for the same key to prevent duplicate sends.
        with _exclusive(path.with_suffix(".lock")):
            if path.exists():
                with path.open("rb") as source:
                    raw = source.read(MAX_RECORDING_BYTES + 1)
                response = read_recording(raw, request, self.expected_revision)
                self.used_recordings[request.key] = raw
                return response
            assert (
                self.ledger is not None
                and self.pricing is not None
                and self.provider is not None
            )
            pricing = self.pricing
            if pricing.config_sha256 is None:
                raise ValueError("pricing must come from a dated configuration file")
            if (pricing.provider, pricing.model) != (request.provider, request.model):
                raise ValueError("pricing does not cover requested model")
            if pricing.currency != self.ledger.currency:
                raise ValueError("pricing currency does not match run cap")
            if type(input_bound) is not int or input_bound < 0:
                raise ValueError("input usage is unbounded")
            if (
                not isinstance(self.provider, FakeProvider)
                or type(self.provider.input_tokens) is not int
                or type(self.provider.output_tokens) is not int
                or not 0 <= self.provider.input_tokens <= input_bound
                or not 0 <= self.provider.output_tokens <= request.max_tokens
            ):
                raise ValueError("fake provider usage cannot be bounded before send")
            reservation = (
                input_bound * pricing.input_unit
                + request.max_tokens * pricing.output_unit
            )
            self.ledger.reserve(request.key, reservation, pricing=asdict(pricing))
            if self.on_reserved is not None:
                self.on_reserved()
            response = self.provider.send(request)
            if (
                type(response.input_tokens) is not int
                or type(response.output_tokens) is not int
                or response.input_tokens < 0
                or response.output_tokens < 0
            ):
                self.ledger.overrun(request.key, reservation)
                raise ValueError("provider usage is malformed or exceeds reservation")
            if (
                response.input_tokens > input_bound
                or response.output_tokens > request.max_tokens
            ):
                actual = (
                    response.input_tokens * pricing.input_unit
                    + response.output_tokens * pricing.output_unit
                )
                self.ledger.overrun(request.key, max(actual, reservation))
                raise ValueError("provider usage exceeds reservation")
            raw = recording(request, response)
            read_recording(raw, request, self.expected_revision)
            actual = (
                response.input_tokens * pricing.input_unit
                + response.output_tokens * pricing.output_unit
            )
            self.ledger.reconcile(request.key, actual)
            # A crash here leaves accounted usage but no reusable recording.
            with path.open("xb") as stream:
                if stream.write(raw) != len(raw):
                    raise OSError("short recording write")
                stream.flush()
                os.fsync(stream.fileno())
            sync_parent(path)
            self.used_recordings[request.key] = raw
            return response
