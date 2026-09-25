"""BlockOS backend application factory (docs/08)."""

from __future__ import annotations

import asyncio
import threading
import time
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from typing import Any

import structlog
from blockos_core.errors import BlockOSError, http_status
from fastapi import FastAPI, Request, Response, WebSocket
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy.exc import DBAPIError, OperationalError

from .chain.indexer import Indexer
from .chain.monitor import ChainMonitor
from .chain.reevaluate import Reevaluator
from .chain.relayer import Relayer
from .chain.service import ChainService
from .config import Settings, load_settings
from .custody import Custody
from .db import Database
from .health import HealthMonitor
from .logging_setup import setup_logging
from .routes import (
    alerts,
    audit,
    auth_users,
    devices,
    explorer,
    forensics,
    investigations,
    publishers,
    reports,
    software,
    system,
)
from .ws import Hub

log = structlog.get_logger("backend")
DASHBOARD_ORIGINS = ["http://127.0.0.1:5173", "http://localhost:5173"]  # docs/10 section 2 (CORS)


def _uuid_or_none(value: str | None) -> str | None:
    """A supplied X-Correlation-Id is used only if it is a UUID (docs/25 section 5.1; the DB columns are UUID)."""
    if not value:
        return None
    try:
        return str(uuid.UUID(value))
    except ValueError:
        return None


def create_app(settings: Settings | None = None, start_workers: bool = True) -> FastAPI:
    settings = settings or load_settings()
    setup_logging(settings.log_dir)
    db = Database(settings.db_url)
    chain = ChainService(settings)
    hub = Hub()
    relayer = Relayer(db, chain, hub.publish)

    def on_indexed(block: int) -> None:
        hub.publish("chain", "chain.indexed", {"indexedBlock": block})

    indexer = Indexer(db, chain, on_indexed)
    monitor = ChainMonitor(db, chain, indexer, hub.publish)
    reevaluator = Reevaluator(db, chain, hub.publish)
    health = HealthMonitor(db, hub.publish)
    custody = Custody(db, chain, relayer, settings.data_dir, settings.keystore_pass)
    stop = threading.Event()

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        hub.loop = asyncio.get_running_loop()
        threads: list[threading.Thread] = []
        if start_workers:
            for name, target in (
                ("indexer", indexer.run_forever),
                ("relayer", relayer.run_forever),
                ("chain-monitor", monitor.run_forever),
                ("reevaluation", reevaluator.run_forever),
                ("health-monitor", health.run_forever),
                ("custody", custody.run_forever),
            ):
                thread = threading.Thread(target=target, args=(stop,), name=name, daemon=True)
                thread.start()
                threads.append(thread)
        yield
        stop.set()
        for thread in threads:
            thread.join(timeout=5)

    app = FastAPI(title="BlockOS Backend", version="0.2.0", lifespan=lifespan)
    app.state.settings = settings
    app.state.db = db
    app.state.chain = chain
    app.state.hub = hub
    app.state.relayer = relayer
    app.state.indexer = indexer
    app.state.monitor = monitor
    app.state.reevaluator = reevaluator
    app.state.health = health
    app.state.custody = custody
    forensics.set_spool_dir(settings.data_dir)
    app.add_middleware(CORSMiddleware, allow_origins=DASHBOARD_ORIGINS, allow_methods=["*"], allow_headers=["*"],
                       expose_headers=["X-Correlation-Id", "X-BlockOS-Chain"])  # fmt: skip

    @app.middleware("http")
    async def correlation(request: Request, call_next: Callable[[Request], Awaitable[Response]]) -> Response:
        supplied = request.headers.get("X-Correlation-Id")
        correlation_id = _uuid_or_none(supplied) or str(uuid.uuid4())
        request_id = str(uuid.uuid4())
        if supplied and correlation_id != supplied.lower():  # docs/25 section 5.1: correlationId is a UUID
            log.warning("malformed X-Correlation-Id replaced", code="BLK-DB-007", correlationId=correlation_id,
                        requestId=request_id, supplied=supplied[:64])  # fmt: skip
        request.state.correlation_id = correlation_id
        started = time.perf_counter()
        response = await call_next(request)
        response.headers["X-Correlation-Id"] = correlation_id
        log.info("request", correlationId=correlation_id, requestId=request_id, method=request.method,
                 path=request.url.path, status=response.status_code,
                 durationMs=round((time.perf_counter() - started) * 1000, 3))  # fmt: skip
        return response

    @app.exception_handler(BlockOSError)
    async def blockos_error(request: Request, exc: BlockOSError) -> JSONResponse:
        cid = str(getattr(request.state, "correlation_id", ""))
        log.warning(exc.message, code=exc.code, correlationId=cid, path=request.url.path)
        return JSONResponse(status_code=http_status(exc.code), content=exc.to_body(cid))

    @app.exception_handler(DBAPIError)
    async def database_error(request: Request, exc: DBAPIError) -> JSONResponse:
        """docs/17 FAIL-01: a lost database is 503 BLK-DB-001 on every endpoint, never a bare 500."""
        if not isinstance(exc, OperationalError) and not exc.connection_invalidated:
            raise exc
        cid = str(getattr(request.state, "correlation_id", ""))
        log.warning("database unavailable", code="BLK-DB-001", correlationId=cid, path=request.url.path)
        return JSONResponse(
            status_code=503, content=BlockOSError("BLK-DB-001", "database unavailable").to_body(cid)
        )

    @app.exception_handler(RequestValidationError)
    async def validation_error(request: Request, exc: RequestValidationError) -> JSONResponse:
        cid = str(getattr(request.state, "correlation_id", ""))
        details: dict[str, Any] = {"errors": [{"loc": list(e["loc"]), "msg": e["msg"]} for e in exc.errors()]}
        return JSONResponse(status_code=422, content=BlockOSError("BLK-DB-007", "request validation failed",
                                                                 details).to_body(cid))  # fmt: skip

    for router in (
        system.router,
        auth_users.router,
        publishers.router,
        software.router,
        devices.router,
        alerts.router,
        audit.router,
        explorer.router,
        forensics.router,
        investigations.router,
        reports.router,
    ):
        app.include_router(router)

    @app.websocket("/ws")
    async def websocket(ws: WebSocket) -> None:
        await hub.serve(ws)

    return app
