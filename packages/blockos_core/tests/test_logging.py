import json
import logging

import pytest
from blockos_core.errors import BlockOSError
from blockos_core.logging import JsonLinesFormatter, format_timestamp


def _record(**extra: object) -> logging.LogRecord:
    record = logging.makeLogRecord({"msg": "hello", "levelname": "INFO", "levelno": logging.INFO})
    for key, value in extra.items():
        setattr(record, key, value)
    return record


def test_json_line_has_required_fields_and_context() -> None:
    line = JsonLinesFormatter("backend").format(_record(correlationId="c-1", deviceId="LAB-PC-01", other=5))
    entry = json.loads(line)
    assert entry["service"] == "backend"
    assert entry["level"] == "INFO"
    assert entry["message"] == "hello"
    assert entry["correlationId"] == "c-1"
    assert entry["deviceId"] == "LAB-PC-01"
    assert entry["extra"] == {"other": 5}
    assert "txHash" not in entry  # fields without a value are omitted


def test_timestamp_is_canonical_utc_microseconds() -> None:
    assert format_timestamp(0.0) == "1970-01-01T00:00:00.000000Z"


def test_unknown_service_rejected() -> None:
    with pytest.raises(ValueError):
        JsonLinesFormatter("not-a-service")


def test_blockos_error_body_and_code_validation() -> None:
    err = BlockOSError("BLK-DB-004", "Resource not found", {"id": "x"})
    assert err.to_body("c-2") == {
        "code": "BLK-DB-004",
        "message": "Resource not found",
        "correlationId": "c-2",
        "details": {"id": "x"},
    }
    with pytest.raises(ValueError):
        BlockOSError("BLK-VAL-001", "bad area")
