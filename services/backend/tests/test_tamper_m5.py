"""TEST-TAMPER-001...005 (docs/19): real evidence (the agent pipeline, anchored on chain, ingested), a DBA attack
(scripts/demo_tamper.py), then a forensic run through API-FOR-10 / API-FOR-06. 005 also runs the DB-only baseline
(evaluation/baselines/db_only_log_verify.py), which must be fooled by the consistent rewrite."""

from __future__ import annotations

import subprocess
import sys
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from blockos_core import canonical
from sqlalchemy import text

from evaluation.baselines.db_only_log_verify import verify_db_only

from .agent_flow import Endpoint, endpoint
from .api_support import REPO_ROOT, Api, db_url_for_tests, make_api

sys.path.insert(0, str(REPO_ROOT / "scripts"))
from demo_tamper import tamper

pytestmark = [pytest.mark.db, pytest.mark.chain]
DEVICE = "LAB-PC-01"


@pytest.fixture(scope="session", autouse=True)
def _migrated() -> None:
    subprocess.run([sys.executable, "-m", "alembic", "-c", "services/backend/alembic.ini", "-x",  # noqa: S603
                    f"url={db_url_for_tests()}", "upgrade", "head"], cwd=REPO_ROOT, check=True, capture_output=True)  # fmt: skip


@pytest.fixture()
def api(tmp_path: Path) -> Iterator[Api]:
    yield from make_api(tmp_path)


@pytest.fixture()
def evidence(api: Api, tmp_path: Path) -> Endpoint:
    ep = endpoint(api, tmp_path, DEVICE)
    for start in (0, 5):  # two anchored batches: seq 1-5 and 6-10
        ep.file_events(5, start=start)
        batch = ep.seal_anchor_upload()
        api.wait_indexed(
            "SELECT 1 FROM audit_batches WHERE batch_id = :b AND chain_confirmed", b=batch["batch_id"]
        )
    return ep


def attack(api: Api, mode: str, seq: int, **kw: Any) -> str:
    with api.client.app.state.db.engine.begin() as conn:  # type: ignore[attr-defined]
        conn.execute(
            text("SELECT set_config('blockos.allow_tamper', 'on', true)")
        )  # a DBA bypasses the guard
        return tamper(conn, DEVICE, 1, mode, seq, **kw)


def forensic_run(api: Api) -> dict[str, Any]:
    from datetime import UTC, datetime, timedelta

    now = datetime.now(UTC)
    body = {"deviceId": DEVICE, "epoch": 1, "windowStart": canonical.format_timestamp(now - timedelta(hours=1)),
            "windowEnd": canonical.format_timestamp(now + timedelta(minutes=5))}  # fmt: skip
    resp = api.client.post(
        "/api/v1/forensics/verify", headers=api.headers("FORENSIC_INVESTIGATOR"), json=body
    )
    assert resp.status_code == 202, resp.text
    run_id = resp.json()["runId"]
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        run = api.client.get(
            f"/api/v1/forensic-runs/{run_id}", headers=api.headers("FORENSIC_INVESTIGATOR")
        ).json()
        if run["run"]["completedAt"]:
            return dict(run)
        time.sleep(0.2)
    raise AssertionError("forensic run did not complete")


def statuses(run: dict[str, Any]) -> dict[int, str]:
    return {e["seq"]: e["status"] for e in run["events"]["items"]}


def batch_status(run: dict[str, Any]) -> list[str]:
    return [b["status"] for b in sorted(run["batches"], key=lambda b: b["onchainRoot"] or "")]


def test_clean_evidence_verifies(api: Api, evidence: Endpoint) -> None:
    run = forensic_run(api)
    assert run["run"]["overallStatus"] == "VERIFIED" and set(statuses(run).values()) == {"VERIFIED"}
    assert len(run["batches"]) == 2 and {b["status"] for b in run["batches"]} == {"VERIFIED"}
    assert {r["state"] for r in api.sql("SELECT state FROM audit_batches")} == {"VERIFIED"}


def test_tamper_001_modify_variants(api: Api, evidence: Endpoint) -> None:
    attack(api, "modify", 3, columns_only=True)  # the payload column only
    run = forensic_run(api)
    s = statuses(run)
    assert (
        s[3] == "TAMPERED"
        and run["run"]["overallStatus"] == "TAMPERED"
        and run["run"]["summary"]["firstAnomalySeq"] == 3
    )
    alert = api.sql("SELECT * FROM alerts WHERE rule = 'ALR-17'")[0]
    assert alert["severity"] == "CRITICAL" and alert["dedupe_key"] == f"{DEVICE}|1|3"


def test_tamper_001_modify_canonical_and_rehashed(api: Api, evidence: Endpoint) -> None:
    attack(api, "modify", 7, set_path="C:\\harmless.txt")  # canonical_json edited, hash left stale
    assert statuses(forensic_run(api))[7] == "TAMPERED"
    attack(api, "modify", 2, set_path="C:\\harmless2.txt", rehash=True)  # hash recomputed, chain not
    run = forensic_run(api)
    s = statuses(run)
    assert s[1] == "VERIFIED" and s[2] == "CHAIN_INVALID" and run["run"]["summary"]["firstAnomalySeq"] == 2
    tampered = [b for b in run["batches"] if b["status"] == "TAMPERED"]
    assert tampered and tampered[0]["computedRoot"] != tampered[0]["onchainRoot"]


def test_tamper_002_delete(api: Api, evidence: Endpoint) -> None:
    attack(api, "delete", 3)
    run = forensic_run(api)
    s = statuses(run)
    assert s[3] == "MISSING" and s[4] == s[5] == "CHAIN_INVALID" and s[1] == s[2] == "VERIFIED"
    assert "TAMPERED" in batch_status(run)


def test_tamper_003_insert(api: Api, evidence: Endpoint) -> None:
    attack(api, "insert", 3)
    run = forensic_run(api)
    s = statuses(run)
    # the planted event links correctly from seq 2 (the attacker computed it), so the break is localised to the
    # renumbered original that follows it; the anchored batch is TAMPERED either way
    assert (
        s[1] == s[2] == "VERIFIED"
        and s[4] == "CHAIN_INVALID"
        and run["run"]["summary"]["firstAnomalySeq"] <= 4
    )
    assert "TAMPERED" in batch_status(run) and run["run"]["overallStatus"] == "TAMPERED"


def test_tamper_004_reorder(api: Api, evidence: Endpoint) -> None:
    attack(api, "reorder", 7)
    run = forensic_run(api)
    s = statuses(run)
    assert s[6] == "VERIFIED" and s[7] == "CHAIN_INVALID" and run["run"]["summary"]["firstAnomalySeq"] == 7
    assert [x for x in batch_status(run) if x == "TAMPERED"]


def test_tamper_005_consistent_rewrite_and_db_only_baseline(api: Api, evidence: Endpoint) -> None:
    attack(api, "rewrite", 3, set_path="C:\\Users\\demo\\harmless.txt")
    run = forensic_run(api)
    assert run["run"]["overallStatus"] == "TAMPERED" and "TAMPERED" in batch_status(run)
    first_batch = [e for e in run["events"]["items"] if e["seq"] <= 5]
    assert {e["status"] for e in first_batch} == {"CHAIN_INVALID"}
    assert {e["reasonCode"] for e in first_batch} == {"BLK-FORENSIC-010"}  # batch-level: no second copy used
    # the DB-only baseline, which trusts PostgreSQL's own references, is fooled
    events = api.sql("SELECT * FROM audit_events WHERE device_id = :d ORDER BY seq", d=DEVICE)
    batches = api.sql("SELECT * FROM audit_batches WHERE device_id = :d", d=DEVICE)
    assert verify_db_only(DEVICE, 1, events, batches).overall_status == "VERIFIED"
