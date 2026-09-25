"""structlog configuration that renders through blockos_core's JSON-lines formatter (docs/25 section 5)."""

from __future__ import annotations

import logging
from pathlib import Path

import structlog
from blockos_core.logging import configure_logging

WORKER_SERVICES = {"indexer": "indexer", "relayer": "relayer", "custody": "custody"}


def setup_logging(log_dir: Path | None) -> None:
    # the worker threads log as their own services (docs/25 section 5.1): logs/indexer|relayer|custody.jsonl
    configure_logging("backend", log_dir, routes=WORKER_SERVICES)
    structlog.configure(
        processors=[
            structlog.contextvars.merge_contextvars,
            structlog.stdlib.render_to_log_kwargs,
        ],
        logger_factory=structlog.stdlib.LoggerFactory(),
        wrapper_class=structlog.stdlib.BoundLogger,
        cache_logger_on_first_use=False,
    )
    logging.getLogger("uvicorn.access").disabled = True  # replaced by the structured request log line
