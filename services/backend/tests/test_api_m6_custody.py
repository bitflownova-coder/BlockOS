"""TEST-API-083 (part 1): the CUSTODY-LOG device — custody key, enrolment through the relayer, chaining, sealing,
anchoring with the custody key, and verification with the forensic engine (docs/07 section 9)."""

from __future__ import annotations

import subprocess
import sys
import time
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from app.custody import DEVICE, record
from blockos_core import canonical, ids

from .api_support import REPO_ROOT, Api, db_url_for_tests, make_api

pytestmark = [pytest.mark.db, pytest.mark.chain]


@pytest.fixture(scope="session", autouse=True)
def _migrated() -> None:
    subprocess.run([sys.executable, "-m", "alembic", "-c", "services/backend/alembic.ini", "-x",  # noqa: S603
                    f"url={db_url_for_tests()}", "upgrade", "head"], cwd=REPO_ROOT, check=True, capture_output=True)  # fmt: skip


@pytest.fixture()
def api(tmp_path: Path) -> Iterator[Api]:
    yield from make_api(tmp_path)


def custody_active(api: Api, timeout: float = 45.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        status = api.client.get("/api/v1/chain/status", headers=api.headers("SECURITY_ADMINISTRATOR")).json()
        if status["custodyDeviceStatus"] == "ACTIVE":
            api.wait_indexed(
                "SELECT 1 FROM devices WHERE device_id = :d AND lifecycle_status = 'ACTIVE'", d=DEVICE
            )
            return
        time.sleep(0.3)
    raise AssertionError(f"CUSTODY-LOG not enrolled: {status}")


def verify_custody(api: Api) -> dict[str, Any]:
    now = datetime.now(UTC)
    body = {"deviceId": DEVICE, "epoch": 1, "windowStart": canonical.format_timestamp(now - timedelta(hours=1)),
            "windowEnd": canonical.format_timestamp(now + timedelta(minutes=5))}  # fmt: skip
    run_id = api.client.post("/api/v1/forensics/verify", headers=api.headers("FORENSIC_INVESTIGATOR"),
                             json=body).json()["runId"]  # fmt: skip
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        run = api.client.get(
            f"/api/v1/forensic-runs/{run_id}", headers=api.headers("FORENSIC_INVESTIGATOR")
        ).json()
        if run["run"]["completedAt"]:
            return dict(run)
        time.sleep(0.2)
    raise AssertionError("forensic run did not complete")


def test_api_083_custody_log_chained_anchored_and_verifiable(api: Api) -> None:
    custody = api.client.app.state.custody  # type: ignore[attr-defined]
    custody_active(api)
    device = api.sql("SELECT * FROM devices WHERE device_id = :d", d=DEVICE)[0]
    assert device["is_virtual"] is True and device["agent_address"] == custody.address.lower()
    assert custody.address.lower() != api.client.app.state.chain.relayer_address().lower()  # type: ignore[attr-defined]
    with api.client.app.state.db.engine.begin() as conn:  # type: ignore[attr-defined]
        seqs = [
            record(conn, "USER_UPDATED", "user", f"u-{i}", details={"field": "displayName"}) for i in range(3)
        ]
    events = api.sql("SELECT * FROM audit_events WHERE device_id = :d ORDER BY seq", d=DEVICE)
    assert [e["seq"] for e in events][-3:] == seqs and all(
        e["event_type"] == "CUSTODY_ACTION" for e in events
    )
    batches = custody.seal_and_anchor()
    onchain = api.chain.reader.call("AuditAnchor", "batchesOf", ids.to_bytes32(DEVICE), 1)
    assert len(onchain) == len(batches) >= 1
    api.wait_indexed("SELECT 1 FROM audit_batches WHERE device_id = :d AND chain_confirmed", d=DEVICE)
    run = verify_custody(api)
    assert run["run"]["overallStatus"] == "VERIFIED"
    assert {e["status"] for e in run["events"]["items"]} == {"VERIFIED"}
