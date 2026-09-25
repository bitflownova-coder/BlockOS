"""TEST-API-140: structured logs (docs/25 section 5.1: fields, BLK codes on WARNING and above, per-service files) and
correlation-ID propagation (section 5.2): agent -> API -> DB rows -> alert, and API -> chain action -> relayer log
with txHash -> CUSTODY_ACTION payload."""

from __future__ import annotations

import ast
import json
import logging
import re
import subprocess
import sys
import uuid
from collections.abc import Iterator
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any

import pytest
from blockos_core.logging import SERVICES, JsonLinesFormatter

from .agent_flow import endpoint
from .api_support import REPO_ROOT, Api, db_url_for_tests, make_api

pytestmark = [pytest.mark.db, pytest.mark.chain]
TIMESTAMP = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$")
BLK = re.compile(r"^BLK-(CHAIN|VERIFY|AGENT|ANCHOR|INGEST|AUTH|DB|CLI|FORENSIC)-\d{3}$")
SOURCES = ("packages/blockos_core/src", "services/backend/app", "services/agent/src", "tools/publisher_cli/src",
           "scripts")  # fmt: skip


@pytest.fixture(scope="session", autouse=True)
def _migrated() -> None:
    subprocess.run([sys.executable, "-m", "alembic", "-c", "services/backend/alembic.ini", "-x",  # noqa: S603
                    f"url={db_url_for_tests()}", "upgrade", "head"], cwd=REPO_ROOT, check=True, capture_output=True)  # fmt: skip


@pytest.fixture()
def api(tmp_path: Path) -> Iterator[Api]:
    yield from make_api(tmp_path)


@pytest.fixture()
def agent_log(tmp_path: Path) -> Iterator[Path]:
    """The agent is a separate process in production (logs/agent.jsonl); here it runs in the test process, so its
    loggers get their own agent-formatted file instead of the backend's root handlers."""
    path = tmp_path / "agent-logs" / "agent.jsonl"
    path.parent.mkdir()
    handler = RotatingFileHandler(path, encoding="utf-8")
    handler.setFormatter(JsonLinesFormatter("agent"))
    logger = logging.getLogger("blockos.agent")
    logger.addHandler(handler)
    logger.propagate, logger.level = False, logging.INFO
    try:
        yield path
    finally:
        logger.removeHandler(handler)
        handler.close()
        logger.propagate, logger.level = True, logging.NOTSET


def read_lines(path: Path) -> list[dict[str, Any]]:
    for handler in logging.getLogger().handlers + logging.getLogger("blockos.agent").handlers:
        handler.flush()
    return [json.loads(x) for x in path.read_text(encoding="utf-8").splitlines()] if path.exists() else []


def test_api_140_correlation_propagation_and_log_schema(api: Api, tmp_path: Path, agent_log: Path) -> None:
    logs = api.settings.log_dir
    # ---- agent -> API -> DB -> alert (one correlationId per upload batch)
    ep = endpoint(api, tmp_path)
    ep.spool.append_event("UNVERIFIED_EXECUTION", "wmi_process", "HIGH", {
        "pid": 4242, "path": "C:\\Users\\demo\\Downloads\\setup.exe", "commandLine": None, "sha256": "0x" + "ab" * 32,
        "reason": "UNVERIFIED_INSTALLER", "matchedStagingId": None, "matchedState": None})  # fmt: skip
    ep.seal_anchor_upload()
    agent = read_lines(agent_log)
    uploaded = [e for e in agent if e["message"] == "events uploaded"]
    assert uploaded and all(e["service"] == "agent" and e["deviceId"] == "LAB-PC-01" for e in uploaded)
    cid = uploaded[0]["correlationId"]
    event = api.sql("SELECT correlation_id FROM audit_events WHERE device_id = 'LAB-PC-01'"
                    " AND event_type = 'UNVERIFIED_EXECUTION'")[0]  # fmt: skip
    assert str(event["correlation_id"]) == cid
    alert = api.sql("SELECT correlation_id FROM alerts WHERE rule = 'ALR-11'")[0]
    assert str(alert["correlation_id"]) == cid
    backend = read_lines(logs / "backend.jsonl")
    assert any(e["message"] == "request" and e.get("correlationId") == cid
               and e["extra"]["path"] == "/api/v1/ingest/events" for e in backend)  # fmt: skip
    # the anchor attempt: agent log with txHash, then the batch upload under the same correlationId
    anchored = next(e for e in agent if e["message"] == "batch anchored")
    assert anchored["txHash"].startswith("0x") and anchored["correlationId"]
    assert any(e["message"] == "request" and e.get("correlationId") == anchored["correlationId"]
               and e["extra"]["path"] == "/api/v1/ingest/batches" for e in backend)  # fmt: skip

    # ---- API -> chain action -> relayer log (txHash) -> CUSTODY_ACTION payload
    rc = str(uuid.uuid4())
    resp = api.client.post("/api/v1/publishers", headers={**api.write_headers(), "X-Correlation-Id": rc},
                           json={"publisherId": "PUB-001", "name": "NovaSoft Demo Ltd",
                                 "initialKey": "0x" + "11" * 20})  # fmt: skip
    assert resp.status_code == 202 and resp.headers["X-Correlation-Id"] == rc
    action = api.wait_action(resp.json()["id"])
    assert action["status"] == "CONFIRMED" and action["correlationId"] == rc
    relayer = [e for e in read_lines(logs / "relayer.jsonl") if e.get("correlationId") == rc]
    assert {e["service"] for e in relayer} == {"relayer"}
    assert any(e.get("txHash") == action["txHash"] and "CONFIRMED" in e["message"] for e in relayer)
    assert not any(e.get("correlationId") == rc for e in backend if e["message"].startswith("chain action"))
    custody = api.wait_indexed  # custody records are written in the action's transaction
    custody("SELECT 1 FROM audit_events WHERE device_id = 'CUSTODY-LOG' AND payload->>'correlationId' = :c"
            " AND payload->>'action' = 'CHAIN_ACTION_CONFIRMED'", c=rc)  # fmt: skip

    # ---- API error bodies echo the correlationId (the dashboard error card shows it)
    ec = str(uuid.uuid4())
    err = api.client.get("/api/v1/publishers/PUB-404", headers={**api.headers("SECURITY_ADMINISTRATOR"),
                                                                "X-Correlation-Id": ec})  # fmt: skip
    assert err.status_code == 404 and err.json()["correlationId"] == ec and err.json()["code"] == "BLK-DB-004"

    # ---- every line written by every service in this flow satisfies docs/25 section 5.1
    files = [*sorted(logs.glob("*.jsonl")), agent_log]
    services = {f.stem for f in files}
    assert {"backend", "relayer", "custody", "agent"} <= services, services
    for path in files:
        for entry in read_lines(path):
            where = f"{path.name}: {entry}"
            assert {"timestamp", "service", "level", "message"} <= set(entry), where
            assert TIMESTAMP.match(entry["timestamp"]) and entry["service"] in SERVICES, where
            assert entry["service"] == path.stem, where  # each service writes its own file
            assert entry["level"] in ("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"), where
            if entry["level"] in ("WARNING", "ERROR", "CRITICAL"):
                assert BLK.match(str(entry.get("code", ""))), (
                    f"no BLK code on a {entry['level']} line: {where}"
                )
            if entry.get("correlationId"):
                uuid.UUID(entry["correlationId"])
            text = json.dumps(entry)
            assert "eyJ" not in text and "Test-SecAdmin-2026" not in text, f"secret-like content: {where}"


def _is_warning_call(node: ast.Call) -> bool:
    f = node.func
    return (isinstance(f, ast.Attribute) and f.attr in ("warning", "error", "exception", "critical")
            and isinstance(f.value, ast.Name) and f.value.id in ("log", "logger"))  # fmt: skip


def _has_code(node: ast.Call) -> bool:
    for kw in node.keywords:
        if kw.arg == "code":  # structlog style
            return True
        if kw.arg == "extra" and isinstance(kw.value, ast.Dict):
            if any(isinstance(k, ast.Constant) and k.value == "code" for k in kw.value.keys):
                return True
    return False


def test_api_140_every_warning_or_error_log_call_has_a_blk_code() -> None:
    """Static half of TEST-API-140: every WARNING/ERROR/CRITICAL/exception log call in BlockOS code names its code."""
    missing: list[str] = []
    for root in SOURCES:
        for path in sorted((REPO_ROOT / root).rglob("*.py")):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.Call) and _is_warning_call(node) and not _has_code(node):
                    missing.append(f"{path.relative_to(REPO_ROOT)}:{node.lineno}")
    assert not missing, "log calls at WARNING or above without a BLK code:\n" + "\n".join(missing)


def test_api_140_every_blk_code_in_the_code_is_catalogued_once() -> None:
    """Codes are unique in docs/25 section 2, and every BLK code literal in BlockOS code is defined there."""
    rows = re.findall(r"^\| (BLK-[A-Z]+-\d{3}) \|", (REPO_ROOT / "docs/25-error-and-observability.md").read_text(
        encoding="utf-8"), flags=re.M)  # fmt: skip
    duplicates = {c for c in rows if rows.count(c) > 1}
    assert not duplicates, f"codes defined twice in docs/25: {sorted(duplicates)}"
    used: dict[str, str] = {}
    for root in SOURCES:
        for path in sorted((REPO_ROOT / root).rglob("*.py")):
            for code in re.findall(r"BLK-[A-Z]+-\d{3}", path.read_text(encoding="utf-8")):
                used.setdefault(code, str(path.relative_to(REPO_ROOT)))
    unknown = {c: where for c, where in used.items() if c not in set(rows)}
    assert not unknown, f"BLK codes used but not in docs/25: {unknown}"
