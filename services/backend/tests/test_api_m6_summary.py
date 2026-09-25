"""TEST-API-121: dashboard summary (API-DASH-01) and CTI components, from real pipeline state."""

from __future__ import annotations

import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path

import pytest
from blockos_agent.collectors.registry import Entry, RegistryInventoryCollector
from blockos_core import cti, ids
from blockos_core.enums import VerificationCode

from .agent_flow import endpoint
from .api_support import REPO_ROOT, Api, db_url_for_tests, make_api
from .test_api_m2 import publish_release, register_publisher
from .test_int_020_reevaluation import settle
from .test_tamper_m5 import forensic_run

pytestmark = [pytest.mark.db, pytest.mark.chain]
UNINSTALL = "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\"


@pytest.fixture(scope="session", autouse=True)
def _migrated() -> None:
    subprocess.run([sys.executable, "-m", "alembic", "-c", "services/backend/alembic.ini", "-x",  # noqa: S603
                    f"url={db_url_for_tests()}", "upgrade", "head"], cwd=REPO_ROOT, check=True, capture_output=True)  # fmt: skip


@pytest.fixture()
def api(tmp_path: Path) -> Iterator[Api]:
    yield from make_api(tmp_path)


def summary(api: Api, role: str = "SECURITY_ADMINISTRATOR") -> dict:  # type: ignore[type-arg]
    resp = api.client.get("/api/v1/dashboard/summary", headers=api.headers(role))
    assert resp.status_code == 200, resp.text
    return dict(resp.json())


def test_api_121_summary_and_cti_components(api: Api, tmp_path: Path) -> None:
    empty = summary(api)  # nothing yet: every component takes its empty case (docs/09 section 4.1)
    assert empty["cti"] == {
        "value": 100,
        "band": "Good",
        "components": {"V": 1.0, "A": 1.0, "C": 1.0, "U": 1.0},
    }
    assert empty["auditIntegrity"]["status"] == "NOT_VERIFIED"

    key, _ = register_publisher(api)
    rk, _hash = publish_release(api, key)
    settle(api, f"/releases/{rk}/approve")
    ep = endpoint(api, tmp_path)
    api.chain.key_tx(ep.key, "AuditAnchor", "recordInstallation", ids.to_bytes32("LAB-PC-01"), bytes.fromhex(rk[2:]),
                     int(VerificationCode.TRUSTED), bytes.fromhex("33" * 32))  # fmt: skip
    api.wait_indexed(
        "SELECT 1 FROM device_software WHERE trust_category = 'TRUSTED'"
    )  # managed item: TRUSTED
    registry: dict[str, Entry] = {}
    inventory = RegistryInventoryCollector(ep.spool, ep.spool.append_event, reader=lambda: dict(registry))
    inventory.poll_once()  # empty baseline
    evil = Entry(UNINSTALL + "EvilTool", "EvilTool", "6.6", "Unknown", None)
    registry[evil.software_key] = evil
    inventory.poll_once()  # unknown item -> ALR-12 (HIGH, not CRITICAL)
    batch = ep.seal_anchor_upload()
    api.wait_indexed(
        "SELECT 1 FROM audit_batches WHERE batch_id = :b AND chain_confirmed", b=batch["batch_id"]
    )
    assert forensic_run(api)["run"]["overallStatus"] == "VERIFIED"

    s = summary(api)
    expected = cti.compute(["TRUSTED", "UNKNOWN"], 1, 0, 0, 0)  # V 0.5, A 1, C 1, U 0.5 -> 75
    assert (s["cti"]["value"], s["cti"]["band"]) == (expected.value, expected.band) == (75, "Attention")
    assert s["cti"]["components"] == {"V": 0.5, "A": 1.0, "C": 1.0, "U": 0.5}
    assert (
        s["counts"]["verifiedSoftware"],
        s["counts"]["unknownSoftware"],
        s["counts"]["revokedSoftware"],
    ) == (1, 1, 0)
    assert s["auditIntegrity"]["status"] == "VERIFIED" and s["auditIntegrity"]["verifiedBatches"] == 1
    assert s["auditIntegrity"]["lastRunAt"] is not None
    assert s["counts"]["openAlertsBySeverity"].get("HIGH") == 1 and s["counts"]["openCriticalAlerts"] == 0
    assert len(s["recentEvents"]) > 0 and s["recentEvents"][0]["deviceId"] == "LAB-PC-01"
    # a publisher gets the reduced view: no CTI, no alerts, no devices (docs/08 API-DASH-01)
    api.add_publisher_user("PUB-001")
    pub = summary(api, "PUBLISHER")
    assert pub["cti"]["value"] is None and pub["recentAlerts"] == [] and pub["recentEvents"] == []
