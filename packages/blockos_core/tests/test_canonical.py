"""TEST-CORE-001 ... TEST-CORE-005: canonical serialisation against the independent TS vectors."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta, timezone
from typing import Any

import pytest
from blockos_core import canonical
from blockos_core.canonical import CanonicalError
from blockos_core.hashing import sha256_hex, to_hex


def _case(vectors: Any, name: str) -> Any:
    return next(c for c in vectors["positive"] if c["name"] == name)


def _assert_vector(case: Any) -> None:
    out = canonical.dumps(case["input"])
    assert to_hex(out) == case["canonicalHex"], case["name"]
    assert sha256_hex(out) == case["sha256"]
    assert canonical.is_canonical(out)


def test_core_001_key_ordering_and_no_whitespace(canonical_vectors: Any) -> None:
    for name in ("key_order_nested", "astral_key_order", "envelope_like", "timestamp_string"):
        _assert_vector(_case(canonical_vectors, name))
    assert canonical.dumps({"b": 1, "a": [1, 2]}) == b'{"a":[1,2],"b":1}'


def test_core_002_nfc_and_non_ascii(canonical_vectors: Any) -> None:
    for name in ("nfc_keys_and_values", "non_ascii", "escapes"):
        _assert_vector(_case(canonical_vectors, name))
    assert canonical.dumps({"k": "é"}) == '{"k":"é"}'.encode()


def test_core_003_explicit_nulls_preserved(canonical_vectors: Any) -> None:
    _assert_vector(_case(canonical_vectors, "nulls_bools_empty"))
    assert canonical.dumps({"a": None}) == b'{"a":null}'  # never omitted


def test_core_004_integers_only(canonical_vectors: Any) -> None:
    _assert_vector(_case(canonical_vectors, "integers"))
    for case in canonical_vectors["negative"]:
        with pytest.raises((CanonicalError, ValueError)):
            canonical.dumps(canonical.loads(case["inputJson"]))
    with pytest.raises(CanonicalError):
        canonical.dumps({"x": 1.0})
    with pytest.raises(CanonicalError):
        canonical.dumps({1: "non-string key"})
    with pytest.raises(CanonicalError):
        canonical.dumps({"x": object()})
    assert canonical.dumps({"flag": True, "n": 1}) == b'{"flag":true,"n":1}'
    assert not canonical.is_canonical(b'{"b":1,"a":2}')


def test_core_005_timestamps(canonical_vectors: Any) -> None:
    ts = canonical_vectors["timestamps"]
    for case in ts["normalize"]:
        assert canonical.normalize_timestamp(case["input"]) == case["expected"], case["input"]
    for text in ts["parseAccepts"]:
        assert canonical.format_timestamp(canonical.parse_timestamp(text)) == text
    for text in ts["parseRejects"]:
        with pytest.raises(CanonicalError):
            canonical.parse_timestamp(text)
    with pytest.raises(CanonicalError):
        canonical.format_timestamp(datetime(2026, 10, 5, 10, 0, 0))  # naive
    with pytest.raises(CanonicalError):
        canonical.normalize_timestamp("not a time")
    fixed = datetime(2026, 10, 5, 12, 0, 0, 123456, tzinfo=timezone(timedelta(hours=2)))
    canonical.set_clock(lambda: fixed)
    try:
        assert canonical.now() == "2026-10-05T10:00:00.123456Z"
    finally:
        canonical.set_clock(None)
    assert canonical.parse_timestamp(canonical.now()).tzinfo == UTC
