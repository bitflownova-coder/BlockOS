"""BlockOS backend application factory (docs/08). M0 provides health and correlation plumbing only."""

from __future__ import annotations

import time
import uuid
from collections.abc import Awaitable, Callable

import structlog
from blockos_core.errors import BlockOSError
from fastapi import APIRouter, FastAPI, Request, Response
from fastapi.responses import JSONResponse

from .config import Settings, load_settings
from .logging_setup import setup_logging

log = structlog.get_logger("backend")
router = APIRouter(prefix="/api/v1")


@router.get("/health", tags=["system"], operation_id="apiSys01Health")
async def health() -> dict[str, str]:
    """API-SYS-01: liveness."""
    return {"status": "ok"}


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or load_settings()
    setup_logging(settings.log_dir)
    app = FastAPI(title="BlockOS Backend", version="0.1.0")
    app.state.settings = settings

    @app.middleware("http")
    async def correlation(request: Request, call_next: Callable[[Request], Awaitable[Response]]) -> Response:
        correlation_id = request.headers.get("X-Correlation-Id") or str(uuid.uuid4())
        request_id = str(uuid.uuid4())
        request.state.correlation_id = correlation_id
        started = time.perf_counter()
        response = await call_next(request)
        response.headers["X-Correlation-Id"] = correlation_id
        log.info(
            "request",
            correlationId=correlation_id,
            requestId=request_id,
            method=request.method,
            path=request.url.path,
            status=response.status_code,
            durationMs=round((time.perf_counter() - started) * 1000, 3),
        )
        return response

    @app.exception_handler(BlockOSError)
    async def blockos_error(request: Request, exc: BlockOSError) -> JSONResponse:
        # HTTP status per code is mapped from docs/25 once endpoints exist (M2); default is 500.
        return JSONResponse(status_code=500, content=exc.to_body(request.state.correlation_id))

    app.include_router(router)
    return app
