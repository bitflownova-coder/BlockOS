from __future__ import annotations

import json
import logging
import uuid

from app.config import Settings
from app.main import create_app
from fastapi.testclient import TestClient

CID_A = "3f1c2a7e-0b5d-4c6e-9a1f-2d3e4f5a6b7c"
CID_B = "8a9b0c1d-2e3f-4a5b-8c6d-7e8f9a0b1c2d"


def test_health_ok_and_correlation_echo(settings: Settings) -> None:
    client = TestClient(create_app(settings))
    response = client.get("/api/v1/health", headers={"X-Correlation-Id": CID_A})
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}
    assert response.headers["X-Correlation-Id"] == CID_A


def test_request_writes_json_log_line_with_correlation(settings: Settings) -> None:
    client = TestClient(create_app(settings))
    client.get("/api/v1/health", headers={"X-Correlation-Id": CID_B})
    for handler in logging.getLogger().handlers:
        handler.flush()
    log_file = settings.log_dir / "backend.jsonl"
    lines = [json.loads(line) for line in log_file.read_text(encoding="utf-8").splitlines()]
    request_lines = [entry for entry in lines if entry["message"] == "request"]
    assert request_lines, "expected a request log line"
    entry = request_lines[-1]
    assert entry["service"] == "backend"
    assert entry["correlationId"] == CID_B
    assert "requestId" in entry
    assert entry["extra"]["path"] == "/api/v1/health"


def test_malformed_correlation_id_is_replaced_by_a_uuid(settings: Settings) -> None:
    """docs/25 section 5.1: correlationId is a UUID; a malformed header gets a fresh one and a WARNING with a code."""
    client = TestClient(create_app(settings))
    response = client.get("/api/v1/health", headers={"X-Correlation-Id": "corr-123"})
    replaced = response.headers["X-Correlation-Id"]
    assert replaced != "corr-123" and str(uuid.UUID(replaced)) == replaced
    for handler in logging.getLogger().handlers:
        handler.flush()
    lines = [
        json.loads(line)
        for line in (settings.log_dir / "backend.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    warning = [e for e in lines if e["message"] == "malformed X-Correlation-Id replaced"][-1]
    assert (warning["level"], warning["code"], warning["correlationId"]) == (
        "WARNING",
        "BLK-DB-007",
        replaced,
    )
