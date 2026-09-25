import json
import logging
import pathlib

import pytest
from blockos_core.errors import BlockOSError
from blockos_core.logging import JsonLinesFormatter, configure_logging, format_timestamp, service_logger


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


def test_routed_loggers_write_their_own_service_file(tmp_path: pathlib.Path) -> None:
    """docs/25 section 5.1: the backend process hosts the indexer, relayer and custody workers; each logs as itself."""
    configure_logging("backend", tmp_path, routes={"relayer": "relayer", "indexer": "indexer"}, stderr=False)
    try:
        logging.getLogger("relayer").info("sent", extra={"txHash": "0x" + "ab" * 32})
        logging.getLogger("indexer.sub").warning("halt", extra={"code": "BLK-CHAIN-009"})
        logging.getLogger("backend").info("request")
        for handler in logging.getLogger().handlers:
            handler.flush()

        def lines(name: str) -> list[dict[str, object]]:
            return [
                json.loads(x) for x in (tmp_path / f"{name}.jsonl").read_text(encoding="utf-8").splitlines()
            ]

        assert [(e["service"], e["message"]) for e in lines("relayer")] == [("relayer", "sent")]
        assert [(e["service"], e["code"]) for e in lines("indexer")] == [("indexer", "BLK-CHAIN-009")]
        assert [(e["service"], e["message"]) for e in lines("backend")] == [("backend", "request")]
    finally:
        configure_logging("backend", None, stderr=False)


def test_unknown_routed_service_rejected() -> None:
    with pytest.raises(ValueError):
        JsonLinesFormatter("backend", {"x": "not-a-service"})


def test_service_logger_writes_its_own_file_without_touching_root(tmp_path: pathlib.Path) -> None:
    root_handlers = list(logging.getLogger().handlers)
    log = service_logger("publisher-cli", tmp_path)
    assert service_logger("publisher-cli", tmp_path) is log and len(log.handlers) == 1  # idempotent
    log.error("release failed", extra={"code": "BLK-CLI-005"})
    for handler in log.handlers:
        handler.flush()
    entry = json.loads((tmp_path / "publisher-cli.jsonl").read_text(encoding="utf-8").splitlines()[-1])
    assert (entry["service"], entry["level"], entry["code"]) == ("publisher-cli", "ERROR", "BLK-CLI-005")
    assert logging.getLogger().handlers == root_handlers
    for handler in list(log.handlers):
        log.removeHandler(handler)
        handler.close()
