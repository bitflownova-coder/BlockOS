"""Structured JSON-lines logging shared by every BlockOS service (docs/25 section 5.1)."""

from __future__ import annotations

import json
import logging
import sys
from datetime import UTC, datetime
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any

# Context fields copied from the log record when present (docs/25 section 5.1).
CONTEXT_FIELDS = ("code", "correlationId", "requestId", "deviceId", "batchId", "releaseKey", "txHash")
SERVICES = ("agent", "install", "backend", "indexer", "relayer", "custody", "publisher-cli", "scripts")
MAX_BYTES = 10 * 1024 * 1024
BACKUP_COUNT = 5

_STANDARD_ATTRS = set(vars(logging.makeLogRecord({}))) | {"message", "asctime"}


def format_timestamp(created: float) -> str:
    """Canonical RFC 3339 UTC timestamp with microseconds and a Z suffix."""
    return datetime.fromtimestamp(created, tz=UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


class JsonLinesFormatter(logging.Formatter):
    """Formats a record as one JSON object. Fields without a value are omitted."""

    def __init__(self, service: str) -> None:
        super().__init__()
        if service not in SERVICES:
            raise ValueError(f"unknown service name: {service!r}")
        self.service = service

    def format(self, record: logging.LogRecord) -> str:
        entry: dict[str, Any] = {
            "timestamp": format_timestamp(record.created),
            "service": self.service,
            "level": record.levelname,
            "message": record.getMessage(),
        }
        extra: dict[str, Any] = {}
        for key, value in vars(record).items():
            if key in _STANDARD_ATTRS or value is None:
                continue
            if key in CONTEXT_FIELDS:
                entry[key] = value
            else:
                extra[key] = value
        if record.exc_info:
            extra["exception"] = self.formatException(record.exc_info)
        if extra:
            entry["extra"] = extra
        return json.dumps(entry, ensure_ascii=False, default=str, separators=(",", ":"))


def configure_logging(service: str, log_dir: Path | None, level: int = logging.INFO) -> logging.Logger:
    """Configure the root logger: JSON lines to logs/<service>.jsonl (rotated) and to stderr."""
    formatter = JsonLinesFormatter(service)
    root = logging.getLogger()
    root.setLevel(level)
    for handler in list(root.handlers):
        root.removeHandler(handler)
        handler.close()
    stream = logging.StreamHandler(sys.stderr)
    stream.setFormatter(formatter)
    root.addHandler(stream)
    if log_dir is not None:
        log_dir.mkdir(parents=True, exist_ok=True)
        file_handler = RotatingFileHandler(
            log_dir / f"{service}.jsonl", maxBytes=MAX_BYTES, backupCount=BACKUP_COUNT, encoding="utf-8"
        )
        file_handler.setFormatter(formatter)
        root.addHandler(file_handler)
    return root
