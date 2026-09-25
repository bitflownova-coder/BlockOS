"""TEST-AGENT-016: `blockos install` re-verifies at a fresh block, launches by extension, records the
installation on chain with the device key, and updates the spool (installations, installed_releases,
INSTALL_EXECUTED). Runs against the live Hardhat node with a fresh deployment."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from blockos_agent.chain import AgentChain
from blockos_agent.config import AgentConfig
from blockos_agent.gatekeeper import Gatekeeper
from blockos_agent.install import EXIT_FAILED, EXIT_INSTALLED, EXIT_REFUSED, Installer, launch_command
from blockos_agent.spool import Spool
from blockos_core import canonical, ids
from blockos_core.enums import RevocationReason, VerificationCode
from blockos_core.hashing import from_hex, sha256_hex
from blockos_core.signing import ReleaseFields, address_of, release_digest, sign_digest
from blockos_core.verification import ReleaseManifest
from eth_account import Account

from tests.support.chain import Chain, fresh_chain_or_skip

from .conftest import ManualClock, payloads

pytestmark = [pytest.mark.chain]


def _installer_script(marker: Path, exit_code: int = 0) -> bytes:
    return (f'@echo off\r\necho installed> "{marker}"\r\nexit /b {exit_code}\r\n').encode()


def _publish(chain: Chain, key: bytes, seq: int, content: bytes, prev: str) -> tuple[str, ReleaseManifest]:
    if seq == 1:
        chain.admin_tx("PublisherRegistry", "registerPublisher", ids.to_bytes32("PUB-001"), "NovaSoft Demo Ltd",
                       b"\x00" * 32, address_of(key))  # fmt: skip
        chain.key_tx(key, "SoftwareRegistry", "registerSoftware", ids.to_bytes32("SW-001"),
                     ids.to_bytes32("PUB-001"), "NovaEditor")  # fmt: skip
    file_hash = sha256_hex(content)
    rk = chain.register_release(key, "SW-001", seq, f"1.{seq - 1}.0", file_hash, prev)
    registry = chain.reader.software_registry
    fields = ReleaseFields(ids.to_bytes32_hex("SW-001"), seq, f"1.{seq - 1}.0", file_hash, prev)
    manifest = ReleaseManifest("PUB-001", "SW-001", seq, f"1.{seq - 1}.0", f"NovaEditor-{seq}.cmd", file_hash, prev,
                               rk, 31337, registry, address_of(key),
                               sign_digest(key, release_digest(31337, registry, fields)))  # fmt: skip
    return rk, manifest


@pytest.fixture()
def live(cfg: AgentConfig, tmp_path: Path) -> tuple[Chain, AgentConfig, bytes]:
    (tmp_path / "chain").mkdir()
    chain = fresh_chain_or_skip(tmp_path / "chain")
    device_key = bytes(Account.create().key)
    chain.fund(address_of(device_key))
    chain.admin_tx("AuditAnchor", "enrollDevice", ids.to_bytes32(cfg.device_id), address_of(device_key))
    cfg.rpc_url = "http://127.0.0.1:8545"
    cfg.deployments = chain.deployments_path
    return chain, cfg, device_key


def _stage(gk: Gatekeeper, clock: ManualClock, cfg: AgentConfig, name: str, content: bytes,
           manifest: ReleaseManifest) -> str:  # fmt: skip
    path = cfg.watch_paths[0] / name
    (path.parent / (name + ".blockos.json")).write_bytes(canonical.dumps(manifest.to_json()))
    path.write_bytes(content)
    before = {r.staging_id for r in gk.spool.all_staged()}
    gk.notice(path)
    clock.advance(2.1)
    gk.tick()
    (sid,) = [r.staging_id for r in gk.spool.all_staged() if r.staging_id not in before]
    return sid


def test_agent_016_install_trusted_records_on_chain(live: tuple[Chain, AgentConfig, bytes], tmp_path: Path,
                                                    clock: ManualClock) -> None:  # fmt: skip
    chain, cfg, device_key = live
    spool = Spool(cfg.spool_path)
    spool.initialise_epoch(cfg.device_id, 1, address_of(device_key))
    agent_chain = AgentChain(cfg)
    gk = Gatekeeper(cfg, spool, agent_chain.reader, clock=clock)
    installer = Installer(gk, agent_chain, device_key)
    pub_key = chain.new_key()

    marker = tmp_path / "installed-1.txt"
    content = _installer_script(marker)
    rk, manifest = _publish(chain, pub_key, 1, content, ids.ZERO32)
    chain.admin_tx("SoftwareRegistry", "approveRelease", from_hex(rk, 32))
    sid = _stage(gk, clock, cfg, "NovaEditor-1.0.0-setup.cmd", content, manifest)
    assert spool.staged(sid).state == "TRUSTED"  # type: ignore[union-attr]

    outcome = installer.install(sid)
    assert outcome.exit_code == EXIT_INSTALLED, outcome.message
    assert marker.read_text().strip() == "installed"  # the installer really ran (cmd /c)
    assert outcome.record is not None and "recordInstallation tx" in outcome.message
    onchain = (
        chain.contracts["AuditAnchor"]
        .functions.getInstallation(from_hex(outcome.record.installation_id, 32))
        .call()
    )
    assert (
        onchain[0]
        and VerificationCode(onchain[4]) == VerificationCode.TRUSTED
        and "0x" + onchain[3].hex() == rk
    )
    row = spool.staged(sid)
    assert row is not None and row.state == "INSTALLED"
    assert spool.installed_sequence("SW-001") == 1
    inst = spool.installations()[0]
    assert (inst["state"], inst["exit_code"], inst["tx_hash"]) == ("INSTALLED", 0, outcome.record.tx_hash)
    executed = payloads(spool, "INSTALL_EXECUTED")[0]
    assert executed["exitCode"] == 0 and executed["installationId"] == outcome.record.installation_id

    # a failing installer: INSTALL_FAILED (exit 1); the user may retry
    marker2 = tmp_path / "installed-2.txt"
    content2 = _installer_script(marker2, exit_code=3)
    rk2, manifest2 = _publish(chain, pub_key, 2, content2, rk)
    chain.admin_tx("SoftwareRegistry", "approveRelease", from_hex(rk2, 32))
    sid2 = _stage(gk, clock, cfg, "NovaEditor-1.1.0-setup.cmd", content2, manifest2)
    failed = installer.install(sid2)
    assert failed.exit_code == EXIT_FAILED and failed.installer_exit_code == 3
    assert spool.staged(sid2).state == "INSTALL_FAILED"  # type: ignore[union-attr]
    assert spool.installed_sequence("SW-001") == 1  # not updated by a failed install
    assert payloads(spool, "INSTALL_EXECUTED")[-1]["exitCode"] == 3

    # the release is revoked after staging: the fresh re-verify refuses and records the refusal on chain
    chain.admin_tx("SoftwareRegistry", "revokeRelease", from_hex(rk2, 32), int(RevocationReason.VULNERABLE))
    refused = installer.install(sid2)
    assert refused.exit_code == EXIT_REFUSED and refused.result is not None
    assert refused.result.verdict == "RELEASE_REVOKED" and refused.record is not None
    onchain = (
        chain.contracts["AuditAnchor"]
        .functions.getInstallation(from_hex(refused.record.installation_id, 32))
        .call()
    )
    assert VerificationCode(onchain[4]) == VerificationCode.RELEASE_REVOKED
    assert spool.staged(sid2).state == "QUARANTINED"  # type: ignore[union-attr]
    assert (cfg.quarantine_dir / sid2 / "quarantine.json").is_file()
    assert (
        json.loads((cfg.quarantine_dir / sid2 / "quarantine.json").read_text())["verdict"]
        == "RELEASE_REVOKED"
    )
    spool.close()


def test_agent_016_launch_by_extension() -> None:
    p = Path(r"C:\staging\x\setup")
    assert launch_command(p.with_suffix(".msi")) == ["msiexec", "/i", str(p.with_suffix(".msi"))]
    assert launch_command(p.with_suffix(".cmd")) == ["cmd", "/c", str(p.with_suffix(".cmd"))]
    assert launch_command(p.with_suffix(".bat")) == ["cmd", "/c", str(p.with_suffix(".bat"))]
    ps1 = launch_command(p.with_suffix(".ps1"))
    assert ps1 is not None and ps1[:4] == ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass"]
    assert launch_command(p.with_suffix(".exe")) == [str(p.with_suffix(".exe"))]
    assert launch_command(p.with_suffix(".msix")) is None and launch_command(p.with_suffix(".appx")) is None
