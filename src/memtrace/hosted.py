"""Canonical hosted requests and a deliberately offline provider interface."""

import hashlib
import re
from collections.abc import Callable
from dataclasses import dataclass
from decimal import Decimal
from typing import Protocol

from memtrace.canonical import decode, encode

MAX_RECORDING_BYTES = 256 * 1024
_SECRET = re.compile(
    r"(?i)(?:sk-[a-z0-9_-]{16,}|api[_-]?key[\s\x22]*[:=][\s\x22]*\S+|bearer\s+[a-z0-9_.-]{16,})"
)


def _clean(value: object) -> None:
    if isinstance(value, dict):
        for key, item in value.items():
            if key.lower() in {
                "headers",
                "authorization",
                "api_key",
                "apikey",
                "password",
                "secret",
            }:
                raise ValueError("recording contains a prohibited field")
            _clean(item)
    elif isinstance(value, list):
        for item in value:
            _clean(item)
    raw = encode(value)
    if len(raw) > MAX_RECORDING_BYTES or _SECRET.search(raw.decode("utf-8")):
        raise ValueError("recording exceeds limit or contains credential-shaped text")


@dataclass(frozen=True, slots=True)
class Request:
    provider: str
    model: str
    temperature: str
    top_p: str
    max_tokens: int
    seed: int | None
    stop: tuple[str, ...]
    tools: tuple[dict[str, object], ...]
    messages: tuple[dict[str, object], ...]
    trial_id: str
    timestamp: str | None = None
    session_id: str | None = None
    request_id: str | None = None

    def envelope(self) -> dict[str, object]:
        if not self.provider or not self.model or not self.trial_id:
            raise ValueError("provider, model and trial ID are required")
        if type(self.max_tokens) is not int or self.max_tokens <= 0:
            raise ValueError("invalid output token bound")
        for value, upper, allow_zero in (
            (self.temperature, 2, True),
            (self.top_p, 1, False),
        ):
            if (
                not isinstance(value, str)
                or re.fullmatch(r"(?:0|[1-9][0-9]*)(?:\.[0-9]+)?", value) is None
            ):
                raise ValueError(
                    "generation settings must use unsigned decimal strings"
                )
            number = Decimal(value)
            if number > upper or (not allow_zero and number == 0):
                raise ValueError("generation setting outside supported range")
        if self.seed is not None and type(self.seed) is not int:
            raise ValueError("invalid generation seed")
        result: dict[str, object] = {
            "provider": self.provider,
            "model": self.model,
            "generation": {
                "temperature": self.temperature,
                "top_p": self.top_p,
                "max_tokens": self.max_tokens,
                "seed": self.seed,
                "stop": list(self.stop),
            },
            "tools": list(self.tools),
            "messages": list(self.messages),
            "trial_id": self.trial_id,
        }
        _clean(result)
        return result

    @property
    def key(self) -> str:
        return hashlib.sha256(encode(self.envelope())).hexdigest()


@dataclass(frozen=True, slots=True)
class Response:
    action: dict[str, object]
    input_tokens: int
    output_tokens: int
    revision: str | None


class Provider(Protocol):
    def send(self, request: Request) -> Response: ...


class RealProvider:
    def send(self, request: Request) -> Response:
        raise NotImplementedError("real provider adapters are outside M-H")


@dataclass
class FakeProvider:
    action: dict[str, object]
    input_tokens: int = 1
    output_tokens: int = 1
    revision: str | None = "fake-v1"
    failure: str | None = None
    sends: int = 0
    trial_actions: dict[str, dict[str, object]] | None = None
    on_send: Callable[[], None] | None = None

    def send(self, request: Request) -> Response:
        self.sends += 1
        if self.on_send is not None:
            self.on_send()
        if self.failure:
            if self.failure == "timeout":
                raise TimeoutError("simulated timeout")
            if self.failure in ("5xx", "drop"):
                raise ConnectionError("simulated provider failure")
            if self.failure == "usage":
                return Response(self.action, -1, self.output_tokens, self.revision)
            if self.failure == "overrun":
                return Response(
                    self.action,
                    self.input_tokens + 30,
                    self.output_tokens,
                    self.revision,
                )
            raise ValueError("unknown fake failure")
        action = (
            self.action
            if self.trial_actions is None
            else self.trial_actions.get(request.trial_id, self.action)
        )
        return Response(action, self.input_tokens, self.output_tokens, self.revision)


def recording(request: Request, response: Response) -> bytes:
    value = {
        "version": 1,
        "request": request.envelope(),
        "key": request.key,
        "response": {
            "action": response.action,
            "input_tokens": response.input_tokens,
            "output_tokens": response.output_tokens,
            "revision": response.revision,
        },
    }
    _clean(value)
    return encode(value)


def read_recording(raw: bytes, request: Request, expected_revision: str) -> Response:
    if len(raw) > MAX_RECORDING_BYTES:
        raise ValueError("recording too large")
    value = decode(raw)
    _clean(value)
    if not isinstance(value, dict) or set(value) != {
        "version",
        "request",
        "key",
        "response",
    }:
        raise ValueError("invalid recording")
    if (
        value["version"] != 1
        or value["key"] != request.key
        or value["request"] != request.envelope()
    ):
        raise ValueError("recording request mismatch")
    response = value["response"]
    if not isinstance(response, dict) or set(response) != {
        "action",
        "input_tokens",
        "output_tokens",
        "revision",
    }:
        raise ValueError("invalid recorded response")
    revision = response["revision"]
    if revision != (None if expected_revision == "unverified" else expected_revision):
        raise ValueError("model revision mismatch")
    action, inputs, outputs = (
        response["action"],
        response["input_tokens"],
        response["output_tokens"],
    )
    if (
        not isinstance(action, dict)
        or type(inputs) is not int
        or type(outputs) is not int
        or inputs < 0
        or outputs < 0
    ):
        raise ValueError("invalid recorded usage or action")
    return Response(action, inputs, outputs, revision)
