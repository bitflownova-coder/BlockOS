"""TEST-AGENT-025 (backend part): the registry inventory drives device_software through ingest. Baseline entries are
BASELINE (no alert); software matching a TRUSTED BlockOS installation within 10 minutes is managed (merged with the
chain-projected row, no alert); anything else is UNKNOWN and raises ALR-12 HIGH (docs/06 section 11, docs/16)."""

from __future__ import annotations

import subprocess
import sys
import uuid
from collections.abc import Iterator
from pathlib import Path

import pytest
from blockos_agent.collectors.registry import Entry, RegistryInventoryCollector
from blockos_core import ids
from blockos_core.enums import VerificationCode

from .agent_flow import endpoint
from .api_support import REPO_ROOT, Api, db_url_for_tests, make_api
from .test_api_m2 import publish_release, register_publisher
from .test_int_020_reevaluation import settle

pytestmark = [pytest.mark.db, pytest.mark.chain]
UNINSTALL = "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\"


@pytest.fixture(scope="session", autouse=True)
def _migrated() -> None:
    subprocess.run([sys.executable, "-m", "alembic", "-c", "services/backend/alembic.ini", "-x",  # noqa: S603
                    f"url={db_url_for_tests()}", "upgrade", "head"], cwd=REPO_ROOT, check=True, capture_output=True)  # fmt: skip


@pytest.fixture()
def api(tmp_path: Path) -> Iterator[Api]:
    yield from make_api(tmp_path)


def test_agent_025_inventory_baseline_managed_unknown_alr12(api: Api, tmp_path: Path) -> None:
    key, _ = register_publisher(api)
    rk, _hash = publish_release(api, key)
    settle(api, f"/releases/{rk}/approve")
    ep = endpoint(api, tmp_path)
    api.chain.key_tx(ep.key, "AuditAnchor", "recordInstallation", ids.to_bytes32("LAB-PC-01"), bytes.fromhex(rk[2:]),
                     int(VerificationCode.TRUSTED), bytes.fromhex("22" * 32))  # fmt: skip
    api.wait_indexed(
        "SELECT 1 FROM device_software WHERE device_id = 'LAB-PC-01' AND trust_category = 'TRUSTED'"
    )
    inst = api.sql("SELECT * FROM installations WHERE device_id = 'LAB-PC-01'")[0]
    ep.spool.append_event("INSTALL_EXECUTED", "gatekeeper", "INFO", {  # as `blockos install` reports it
        "stagingId": str(uuid.uuid4()), "releaseKey": rk, "softwareId": "SW-001", "releaseSequence": 1,
        "version": "1.0.0", "installNonce": inst["install_nonce"], "exitCode": 0,
        "installationId": inst["installation_id"], "recordTxHash": inst["tx_hash"],
    })  # fmt: skip

    office = Entry(UNINSTALL + "Office", "Office", "16.0", "Microsoft", None)
    registry = {office.software_key: office}
    collector = RegistryInventoryCollector(ep.spool, ep.spool.append_event, reader=lambda: dict(registry))
    assert collector.poll_once() == (1, 0)  # baseline
    nova = Entry(UNINSTALL + "NovaEditor", "NovaEditor", "1.0.0", "NovaSoft Demo Ltd", None)
    evil = Entry(UNINSTALL + "EvilTool", "EvilTool", "6.6", "Unknown", None)
    registry.update({nova.software_key: nova, evil.software_key: evil})
    assert collector.poll_once() == (2, 0)
    ep.upload()

    rows = {
        r["display_name"]: r for r in api.sql("SELECT * FROM device_software WHERE device_id = 'LAB-PC-01'")
    }
    assert set(rows) == {
        "Office",
        "NovaEditor",
        "EvilTool",
    }  # the synthetic managed row was merged, not duplicated
    assert (rows["Office"]["trust_category"], rows["Office"]["is_baseline"]) == ("BASELINE", True)
    assert (rows["NovaEditor"]["trust_category"], rows["NovaEditor"]["managed_release_key"]) == (
        "TRUSTED",
        rk,
    )
    assert rows["NovaEditor"]["software_key"] == nova.software_key
    assert (rows["EvilTool"]["trust_category"], rows["EvilTool"]["managed_release_key"]) == ("UNKNOWN", None)
    alr12 = api.sql("SELECT * FROM alerts WHERE rule = 'ALR-12'")
    assert [(a["severity"], a["dedupe_key"]) for a in alr12] == [("HIGH", f"LAB-PC-01|{evil.software_key}")]

    del registry[evil.software_key]
    assert collector.poll_once() == (0, 1)
    ep.upload()
    removed = api.sql(
        "SELECT removed_at FROM device_software WHERE device_id = 'LAB-PC-01' AND display_name = 'EvilTool'"
    )
    assert removed[0]["removed_at"] is not None
    listed = api.client.get(
        "/api/v1/devices/LAB-PC-01/software", headers=api.headers("SECURITY_ADMINISTRATOR")
    )
    assert [s["displayName"] for s in listed.json()["items"]] == [
        "NovaEditor"
    ]  # baseline hidden, removed hidden
