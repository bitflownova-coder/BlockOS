"""Structured JSON-lines logging shared by every BlockOS service (docs/25 section 5.1)."""

from __future__ import annotations

import json
import logging
import sys
from collections.abc import Mapping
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


def _check_service(service: str) -> str:
    if service not in SERVICES:
        raise ValueError(f"unknown service name: {service!r}")
    return service


def _routed(name: str, routes: Mapping[str, str]) -> str | None:
    """The service a logger name is routed to: `relayer` and `relayer.x` go to routes["relayer"]."""
    for prefix, service in routes.items():
        if name == prefix or name.startswith(prefix + "."):
            return service
    return None


class JsonLinesFormatter(logging.Formatter):
    """Formats a record as one JSON object. Fields without a value are omitted.

    `routes` maps logger-name prefixes to the service they report as: the backend process hosts the indexer,
    relayer and custody workers, which log as their own services (docs/25 section 5.1)."""

    def __init__(self, service: str, routes: Mapping[str, str] | None = None) -> None:
        super().__init__()
        self.service = _check_service(service)
        self.routes = {prefix: _check_service(svc) for prefix, svc in (routes or {}).items()}

    def format(self, record: logging.LogRecord) -> str:
        entry: dict[str, Any] = {
            "timestamp": format_timestamp(record.created),
            "service": _routed(record.name, self.routes) or self.service,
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


class _ServiceFilter(logging.Filter):
    """Passes the records of one service: its routed logger names, or (for the default service) all others."""

    def __init__(self, service: str, default: str, routes: Mapping[str, str]) -> None:
        super().__init__()
        self.service, self.default, self.routes = service, default, routes

    def filter(self, record: logging.LogRecord) -> bool:
        return (_routed(record.name, self.routes) or self.default) == self.service


def configure_logging(service: str, log_dir: Path | None, level: int = logging.INFO, *,
                      routes: Mapping[str, str] | None = None, stderr: bool = True) -> logging.Logger:  # fmt: skip
    """Configure the root logger: JSON lines to logs/<service>.jsonl (rotated, 10 MB x 5) and to stderr.

    With `routes`, records of the routed loggers are written as their own service to logs/<routed>.jsonl.
    `stderr=False` keeps a CLI's console output clean (the JSON lines still go to the file)."""
    formatter = JsonLinesFormatter(service, routes)
    root = logging.getLogger()
    root.setLevel(level)
    for handler in list(root.handlers):
        root.removeHandler(handler)
        handler.close()
    if stderr:
        stream = logging.StreamHandler(sys.stderr)
        stream.setFormatter(formatter)
        root.addHandler(stream)
    if log_dir is not None:
        log_dir.mkdir(parents=True, exist_ok=True)
        for name in dict.fromkeys([service, *formatter.routes.values()]):
            file_handler = RotatingFileHandler(
                log_dir / f"{name}.jsonl", maxBytes=MAX_BYTES, backupCount=BACKUP_COUNT, encoding="utf-8"
            )
            file_handler.setFormatter(formatter)
            file_handler.addFilter(_ServiceFilter(name, service, formatter.routes))
            root.addHandler(file_handler)
    return root


def service_logger(service: str, log_dir: Path) -> logging.Logger:
    """A named logger writing JSON lines to <log_dir>/<service>.jsonl only, leaving the root logger alone.

    For CLI tools and scripts (`publisher-cli`, `scripts`): their console output stays human-readable and a host
    process's own handlers (e.g. a test runner's) are not replaced."""
    formatter = JsonLinesFormatter(service)
    logger = logging.getLogger(f"blockos.{service}")
    logger.setLevel(logging.INFO)
    logger.propagate = False
    target = (log_dir / f"{service}.jsonl").resolve()
    if not any(getattr(h, "baseFilename", None) == str(target) for h in logger.handlers):
        log_dir.mkdir(parents=True, exist_ok=True)
        handler = RotatingFileHandler(target, maxBytes=MAX_BYTES, backupCount=BACKUP_COUNT, encoding="utf-8")
        handler.setFormatter(formatter)
        logger.addHandler(handler)
    return logger
