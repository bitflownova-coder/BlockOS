"""Canonical serialisation (docs/07 section 2, frozen).

UTF-8; keys sorted by code point, recursively; no whitespace; non-ASCII emitted raw; strings (keys and
values) NFC-normalised; explicit nulls; integers only (floats rejected); timestamps are RFC 3339 UTC
strings with exactly 6 fractional digits and a Z suffix.
"""

from __future__ import annotations

import json
import re
import unicodedata
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

TIMESTAMP_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$")
TIMESTAMP_FORMAT = "%Y-%m-%dT%H:%M:%S.%fZ"


class CanonicalError(ValueError):
    """Input cannot be represented canonically (maps to BLK-INGEST-003 at API boundaries)."""


def normalize(value: Any) -> Any:
    """Return an NFC-normalised copy containing only dict/list/str/int/bool/None."""
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        raise CanonicalError("floats are not allowed in canonical structures")
    if isinstance(value, str):
        return unicodedata.normalize("NFC", value)
    if isinstance(value, (list, tuple)):
        return [normalize(item) for item in value]
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for key, item in value.items():
            if not isinstance(key, str):
                raise CanonicalError(f"object keys must be strings, got {type(key).__name__}")
            nkey = unicodedata.normalize("NFC", key)
            if nkey in out:
                raise CanonicalError(f"duplicate key after NFC normalisation: {nkey!r}")
            out[nkey] = normalize(item)
        return out
    raise CanonicalError(f"unsupported type {type(value).__name__}")


def dumps(value: Any) -> bytes:
    """Canonical UTF-8 bytes of a JSON-compatible value."""
    text = json.dumps(
        normalize(value), sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    )
    return text.encode("utf-8")


def loads(data: bytes | str) -> Any:
    """Parse JSON, rejecting floats and NaN/Infinity (they can never have been canonical)."""

    def _reject_float(literal: str) -> float:
        raise CanonicalError(f"float literal {literal} is not allowed")

    def _reject_constant(literal: str) -> float:
        raise CanonicalError(f"{literal} is not allowed")

    text = data.decode("utf-8") if isinstance(data, bytes) else data
    return json.loads(text, parse_float=_reject_float, parse_constant=_reject_constant)


def is_canonical(data: bytes) -> bool:
    try:
        return dumps(loads(data)) == data
    except (CanonicalError, ValueError):
        return False


def format_timestamp(dt: datetime) -> str:
    """UTC, truncated to microseconds, e.g. 2026-10-05T10:15:02.123456Z. Naive datetimes are rejected."""
    if dt.tzinfo is None or dt.utcoffset() is None:
        raise CanonicalError("naive datetime: collectors must attach a timezone")
    return dt.astimezone(UTC).strftime(TIMESTAMP_FORMAT)


def parse_timestamp(text: str) -> datetime:
    """Parse the exact canonical form only."""
    if not isinstance(text, str) or not TIMESTAMP_RE.match(text):
        raise CanonicalError(f"not a canonical timestamp: {text!r}")
    return datetime.strptime(text, TIMESTAMP_FORMAT).replace(tzinfo=UTC)


def normalize_timestamp(text: str) -> str:
    """Convert an ISO 8601 string with an offset to canonical form (fractions beyond 6 digits truncated)."""
    try:
        dt = datetime.fromisoformat(text)
    except ValueError as exc:
        raise CanonicalError(f"invalid ISO 8601 timestamp: {text!r}") from exc
    return format_timestamp(dt)


def _system_clock() -> datetime:
    return datetime.now(UTC)


_clock: Callable[[], datetime] = _system_clock


def set_clock(clock: Callable[[], datetime] | None) -> None:
    """Inject a clock for tests (docs/14 section 4); None restores the system clock."""
    global _clock
    _clock = clock or _system_clock


def now() -> str:
    return format_timestamp(_clock())
