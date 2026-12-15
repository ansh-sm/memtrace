"""The restricted, versioned JSON encoding used by provenance records."""

import json

_MAX_INTEGER = (1 << 53) - 1


def _validate(value: object) -> None:
    if value is None or isinstance(value, (str, bool)):
        return
    if isinstance(value, int) and -_MAX_INTEGER <= value <= _MAX_INTEGER:
        return
    if isinstance(value, list):
        for item in value:
            _validate(item)
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise ValueError("JSON object keys must be strings")
            _validate(item)
        return
    raise ValueError("unsupported canonical JSON value")


def encode(value: object) -> bytes:
    """Encode sorted Unicode keys, compact separators and exact UTF-8."""
    try:
        _validate(value)
        return json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    except (UnicodeError, RecursionError) as exc:
        raise ValueError("invalid canonical JSON value") from exc


def _unique_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def decode(raw: bytes) -> object:
    """Read only our canonical encoding, including rejection of duplicate keys."""
    try:
        result: object = json.loads(
            raw.decode("utf-8"), object_pairs_hook=_unique_pairs
        )
        if encode(result) != raw:
            raise ValueError("input is not canonical JSON")
        return result
    except (UnicodeError, RecursionError) as exc:
        raise ValueError("invalid canonical JSON encoding") from exc
