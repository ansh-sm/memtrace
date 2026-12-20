"""Crash-conservative, append-only budget accounting for fake hosted runs."""

import hashlib
import tomllib
from dataclasses import dataclass
from datetime import date
from pathlib import Path

from memtrace.canonical import decode, encode
from memtrace.log import LogFile, _exclusive, sync_parent


@dataclass(frozen=True, slots=True)
class Pricing:
    provider: str
    model: str
    currency: str
    as_of: str
    input_unit: int
    output_unit: int
    config_sha256: str | None = None

    def __post_init__(self) -> None:
        if not all(
            isinstance(x, str) and x
            for x in (self.provider, self.model, self.currency, self.as_of)
        ):
            raise ValueError("invalid pricing identity")
        date.fromisoformat(self.as_of)
        if any(
            type(x) is not int or x < 0 for x in (self.input_unit, self.output_unit)
        ):
            raise ValueError("unbounded pricing")

    @classmethod
    def load(cls, path: Path) -> "Pricing":
        raw = path.read_bytes()
        value = tomllib.loads(raw.decode("utf-8"))
        if set(value) != {
            "provider",
            "model",
            "currency",
            "as_of",
            "input_unit",
            "output_unit",
        }:
            raise ValueError("incomplete pricing")
        if not all(
            isinstance(value[k], str) and value[k]
            for k in ("provider", "model", "currency", "as_of")
        ):
            raise ValueError("invalid pricing identity")
        date.fromisoformat(value["as_of"])
        if any(
            type(value[k]) is not int or value[k] < 0
            for k in ("input_unit", "output_unit")
        ):
            raise ValueError("unbounded pricing")
        return cls(**value, config_sha256=hashlib.sha256(raw).hexdigest())


class Ledger:
    def __init__(
        self,
        path: Path,
        cap: int,
        *,
        currency: str = "credits",
        file_factory: type[LogFile] = LogFile,
    ) -> None:
        if type(cap) is not int or cap < 0 or not currency:
            raise ValueError("invalid cap")
        self.path, self.cap, self.file_factory = path, cap, file_factory
        self.currency = currency

    def _read(self) -> tuple[dict[str, int], set[str]]:
        outstanding: dict[str, int] = {}
        reconciled: set[str] = set()
        if not self.path.exists():
            return outstanding, reconciled
        raw = self.path.read_bytes()
        if raw and not raw.endswith(b"\n"):
            raise ValueError("ledger has incomplete record; manual recovery required")
        lines = raw.splitlines()
        if not lines:
            raise ValueError("empty ledger")
        if decode(lines[0]) != {
            "kind": "config",
            "cap": self.cap,
            "currency": self.currency,
        }:
            raise ValueError("ledger budget does not match run configuration")
        for line in lines[1:]:
            row = decode(line)
            if not isinstance(row, dict) or set(row) not in (
                {"kind", "id", "amount"},
                {"kind", "id", "amount", "pricing"},
            ):
                raise ValueError("invalid ledger")
            key, amount = row["id"], row["amount"]
            if not isinstance(key, str) or type(amount) is not int or amount < 0:
                raise ValueError("invalid ledger amount")
            if row["kind"] == "intent" and key not in outstanding:
                outstanding[key] = amount
            elif (
                row["kind"] == "reconcile"
                and key in outstanding
                and key not in reconciled
                and amount <= outstanding[key]
            ):
                outstanding[key] = amount
                reconciled.add(key)
            elif (
                row["kind"] == "overrun"
                and key in outstanding
                and key not in reconciled
                and amount >= outstanding[key]
            ):
                outstanding[key] = amount
                reconciled.add(key)
                reconciled.add("!overrun!")
            else:
                raise ValueError("invalid ledger transition")
        return outstanding, reconciled

    def _append(self, row: dict[str, object]) -> None:
        created = not self.path.exists()
        with self.path.open("ab") as stream:
            output = self.file_factory(stream)
            output.write(encode(row) + b"\n")
            output.flush()
            output.fsync()
        if created:
            sync_parent(self.path)

    def reserve(
        self, key: str, amount: int, *, pricing: dict[str, object] | None = None
    ) -> None:
        with _exclusive(self.path.with_name(self.path.name + ".lock")):
            state, reconciled = self._read()
            if (
                key in state
                or "!overrun!" in reconciled
                or type(amount) is not int
                or amount < 0
                or sum(state.values()) + amount > self.cap
            ):
                raise ValueError("budget exhausted or duplicate intent")
            if not self.path.exists():
                self._append(
                    {"kind": "config", "cap": self.cap, "currency": self.currency}
                )
            self._append(
                {"kind": "intent", "id": key, "amount": amount, "pricing": pricing}
            )

    def reconcile(self, key: str, amount: int) -> None:
        with _exclusive(self.path.with_name(self.path.name + ".lock")):
            state, reconciled = self._read()
            if (
                key not in state
                or key in reconciled
                or type(amount) is not int
                or not 0 <= amount <= state[key]
            ):
                raise ValueError("invalid or unbounded usage")
            self._append({"kind": "reconcile", "id": key, "amount": amount})

    def spent(self) -> int:
        with _exclusive(self.path.with_name(self.path.name + ".lock")):
            state, _ = self._read()
            return sum(state.values())

    def overrun(self, key: str, amount: int) -> None:
        with _exclusive(self.path.with_name(self.path.name + ".lock")):
            state, reconciled = self._read()
            if (
                key not in state
                or key in reconciled
                or type(amount) is not int
                or amount < state[key]
            ):
                raise ValueError("invalid overrun")
            self._append({"kind": "overrun", "id": key, "amount": amount})
