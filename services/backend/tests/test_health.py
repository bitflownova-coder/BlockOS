from __future__ import annotations

import json
import logging

from app.config import Settings
from app.main import create_app
from fastapi.testclient import TestClient


def test_health_ok_and_correlation_echo(settings: Settings) -> None:
    client = TestClient(create_app(settings))
    response = client.get("/api/v1/health", headers={"X-Correlation-Id": "corr-123"})
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}
    assert response.headers["X-Correlation-Id"] == "corr-123"


def test_request_writes_json_log_line_with_correlation(settings: Settings) -> None:
    client = TestClient(create_app(settings))
    client.get("/api/v1/health", headers={"X-Correlation-Id": "corr-456"})
    for handler in logging.getLogger().handlers:
        handler.flush()
    log_file = settings.log_dir / "backend.jsonl"
    lines = [json.loads(line) for line in log_file.read_text(encoding="utf-8").splitlines()]
    request_lines = [entry for entry in lines if entry["message"] == "request"]
    assert request_lines, "expected a request log line"
    entry = request_lines[-1]
    assert entry["service"] == "backend"
    assert entry["correlationId"] == "corr-456"
    assert "requestId" in entry
    assert entry["extra"]["path"] == "/api/v1/health"
