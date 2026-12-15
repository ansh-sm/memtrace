import os
import subprocess
import sys

import pytest
from hypothesis import given
from hypothesis import strategies as st

from memtrace.canonical import decode, encode
from memtrace.entry import Entry, EntryMetadata, SourceType, content_digest

_TEXT = st.text()
_SCALARS = st.none() | st.booleans() | st.integers(-(2**53 - 1), 2**53 - 1) | _TEXT
_JSON = st.recursive(
    _SCALARS,
    lambda child: st.lists(child) | st.dictionaries(_TEXT, child),
    max_leaves=12,
)


@given(_JSON)
def test_canonical_round_trip(value: object) -> None:
    encoded = encode(value)
    assert decode(encoded) == value
    assert encode(decode(encoded)) == encoded


def test_canonical_bytes_and_separate_processes() -> None:
    program = (
        "import sys; from memtrace.canonical import encode; "
        "sys.stdout.buffer.write(encode(dict.fromkeys({'β','a','é'}, [1,None])))"
    )
    golden = '{"a":[1,null],"é":[1,null],"β":[1,null]}'.encode()
    for seed in ("11", "67"):
        assert (
            subprocess.check_output(
                [sys.executable, "-c", program],
                env={**os.environ, "PYTHONHASHSEED": seed, "PYTHONUTF8": "1"},
                timeout=10,
            )
            == golden
        )
    assert encode("é") != encode("e\u0301")


@pytest.mark.parametrize(
    "invalid",
    [
        b'{"a":1,"a":2}',
        b'{ "a":1}',
        b'{"z":1,"a":2}',
        b"1.0",
        b"NaN",
        b"Infinity",
        b"-0",
        b"9007199254740992",
        b'"\\ud800"',
        b'"\\u0061"',
        b"\xef\xbb\xbf{}",
    ],
)
def test_noncanonical_input_is_rejected(invalid: bytes) -> None:
    with pytest.raises(ValueError):
        decode(invalid)


@given(_TEXT)
def test_entry_round_trip(content: str) -> None:
    meta = EntryMetadata(
        "log1",
        "entry1",
        content_digest(content),
        "writer",
        "session",
        SourceType.AGENT,
        ("parent",),
        "2026-12-15T08:00:00.000000Z",
        "1" * 64,
    )
    entry = Entry(meta, content, meta.digest(), "0" * 128)
    assert Entry.from_bytes(entry.to_bytes()) == entry
