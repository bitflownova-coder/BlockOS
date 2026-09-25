"""Gatekeeper unit tests: TEST-AGENT-010 ... 015 and 017 (the real evaluate() over an in-memory chain)."""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path

import pytest
from blockos_agent.config import AgentConfig
from blockos_agent.gatekeeper import Gatekeeper, is_installer_candidate
from blockos_agent.install import EXIT_REFUSED, Installer
from blockos_agent.spool import Spool
from blockos_core import hashchain
from blockos_core.enums import PublisherStatus, ReleaseStatus

from tests.support.fake_chain import FakeChain

from .conftest import DEVICE, ManualClock, drop, payloads

GENUINE = b"@echo off\r\nREM NovaEditor 1.0.0 test installer\r\nexit /b 0\r\n"


def _stage_and_verify(gk: Gatekeeper, clock: ManualClock, path: Path) -> str:
    before = {r.staging_id for r in gk.spool.all_staged()}
    gk.notice(path)
    clock.advance(gk.t.stability_s + 0.1)
    gk.tick()
    if not {r.staging_id for r in gk.spool.all_staged()} - before:  # no sidecar: waits up to 5 s for one
        clock.advance(gk.t.manifest_wait_s + 0.1)
        gk.tick()
    new = [r.staging_id for r in gk.spool.all_staged() if r.staging_id not in before]
    assert len(new) == 1, "the file was not staged exactly once"
    return new[0]


def test_agent_010_detection_filters_and_stability(
    cfg: AgentConfig, gk: Gatekeeper, clock: ManualClock
) -> None:
    downloads = cfg.watch_paths[0]
    for name in ("a.exe", "b.MSI", "c.msix", "d.appx", "e.cmd", "f.bat", "g.ps1"):
        assert is_installer_candidate(downloads / name, cfg)
    for name in ("a.exe.crdownload", "b.part", "c.tmp", "d.partial", "~$e.exe", "notes.txt", "x.cmd.blockos.json",
                 "x.cmd.blockos-staged.txt"):  # fmt: skip
        assert not is_installer_candidate(downloads / name, cfg)
    assert not is_installer_candidate(cfg.staging_dir / "abc" / "a.exe", cfg)

    path = drop(cfg, "setup.cmd", GENUINE)
    gk.notice(path)
    clock.advance(1.0)
    gk.tick()
    assert gk.spool.all_staged() == []  # not yet stable for 2 s
    path.write_bytes(GENUINE + b"REM still downloading\r\n")  # a write restarts the stability window
    clock.advance(1.5)
    gk.tick()
    assert gk.spool.all_staged() == []
    clock.advance(2.1)
    gk.tick()
    assert gk.spool.all_staged() == []  # stable; now waiting up to 5 s for a manifest sidecar
    clock.advance(5.1)
    gk.tick()
    assert len(gk.spool.all_staged()) == 1

    zero = drop(cfg, "empty.cmd", b"")
    gk.notice(zero)
    clock.advance(7.3)
    gk.tick()
    gk.tick()
    assert zero.exists() and len(gk.spool.all_staged()) == 1  # zero-byte files are ignored


def test_agent_010_manifest_pairing_waits_up_to_5s(cfg: AgentConfig, gk: Gatekeeper, fake: FakeChain,
                                                    clock: ManualClock) -> None:  # fmt: skip
    rk, _ = fake.add_release(1, GENUINE, ReleaseStatus.APPROVED)
    path = drop(cfg, "NovaEditor-1.0.0-setup.cmd", GENUINE)
    gk.notice(path)
    clock.advance(2.1)
    gk.tick()  # stable, but the sidecar has not arrived yet
    assert gk.spool.all_staged() == []
    clock.advance(3.0)
    manifest = fake.manifest(rk, path.name).to_json()
    (path.parent / (path.name + ".blockos.json")).write_text(json.dumps(manifest), encoding="utf-8")
    gk.tick()
    row = gk.spool.all_staged()[0]
    assert row.manifest_json is not None and row.claimed_release_key == rk
    assert payloads(gk.spool, "INSTALLER_DETECTED")[0]["manifestPresent"] is True

    lone = drop(cfg, "other.cmd", b"@echo other\r\n")
    gk.notice(lone)
    clock.advance(2.1)
    gk.tick()
    clock.advance(4.0)
    gk.tick()
    assert len(gk.spool.all_staged()) == 1  # still waiting for a sidecar (< 5 s)
    clock.advance(1.1)
    gk.tick()
    assert len(gk.spool.all_staged()) == 2 and gk.spool.all_staged()[1].manifest_json is None


def test_agent_011_staging_move_read_only_placeholder(cfg: AgentConfig, gk: Gatekeeper, fake: FakeChain,
                                                      clock: ManualClock) -> None:  # fmt: skip
    rk, _ = fake.add_release(1, GENUINE, ReleaseStatus.APPROVED)
    path = drop(
        cfg, "NovaEditor-1.0.0-setup.cmd", GENUINE, fake.manifest(rk, "NovaEditor-1.0.0-setup.cmd").to_json()
    )
    sid = _stage_and_verify(gk, clock, path)
    staged = cfg.staging_dir / sid / path.name
    assert not path.exists() and staged.read_bytes() == GENUINE
    assert (cfg.staging_dir / sid / (path.name + ".blockos.json")).is_file()
    assert not os.stat(staged).st_mode & stat.S_IWRITE  # read-only
    note = path.with_name(path.name + ".blockos-staged.txt")
    assert sid in note.read_text(encoding="utf-8") and "blockos-agent status" in note.read_text(
        encoding="utf-8"
    )


def test_agent_011_locked_file_is_left_in_place(cfg: AgentConfig, gk: Gatekeeper) -> None:
    win32file = pytest.importorskip("win32file")
    path = drop(cfg, "locked.cmd", GENUINE)
    handle = win32file.CreateFile(
        str(path), win32file.GENERIC_READ, 0, None, win32file.OPEN_EXISTING, 0, None
    )
    try:
        assert gk.stage(path, None) is None  # BLK-AGENT-007 after the retries
    finally:
        handle.Close()
    assert path.read_bytes() == GENUINE
    row = gk.spool.all_staged()[0]
    assert row.state == "STAGING" and row.staged_path == str(path)


@pytest.mark.parametrize(
    ("scenario", "verdict"),
    [
        ("tampered", "HASH_MISMATCH"),
        ("edited-manifest", "BAD_SIGNATURE"),
        ("unknown", "UNKNOWN_RELEASE"),
        ("revoked", "RELEASE_REVOKED"),
    ],
)
def test_agent_012_hard_failures_are_quarantined(cfg: AgentConfig, gk: Gatekeeper, fake: FakeChain,
                                                  clock: ManualClock, scenario: str, verdict: str) -> None:  # fmt: skip
    rk, _ = fake.add_release(1, GENUINE, ReleaseStatus.APPROVED)
    name = "NovaEditor-1.0.0-setup.cmd"
    manifest = fake.manifest(rk, name).to_json()
    content = GENUINE
    if scenario == "tampered":
        content = GENUINE + b"REM injected-payload-marker\r\n"
    elif scenario == "edited-manifest":
        content = GENUINE + b"REM injected-payload-marker\r\n"
        manifest["fileHash"] = "0x" + "ab" * 32
    elif scenario == "unknown":
        content, manifest = b"@echo unregistered\r\n", None  # type: ignore[assignment]
    elif scenario == "revoked":
        fake.set_status(rk, ReleaseStatus.REVOKED)
    sid = _stage_and_verify(gk, clock, drop(cfg, name, content, manifest))
    row = gk.spool.staged(sid)
    assert row is not None and (row.state, row.verdict) == ("QUARANTINED", verdict)
    qdir = cfg.quarantine_dir / sid
    assert (qdir / name).is_file() and not (cfg.staging_dir / sid).exists()
    record = json.loads((qdir / "quarantine.json").read_text(encoding="utf-8"))
    assert record["verdict"] == verdict and record["checks"]
    event = payloads(gk.spool, "VERIFICATION_RESULT")[-1]
    assert event["installerState"] == "QUARANTINED" and event["verdict"] == verdict
    # quarantine is final: never re-verified automatically
    clock.advance(3600)
    assert gk.due_for_reverify() == []


@pytest.mark.parametrize("cause", ["NOT_APPROVED", "PUBLISHER_SUSPENDED"])
def test_agent_013_holds(
    cfg: AgentConfig, gk: Gatekeeper, fake: FakeChain, clock: ManualClock, cause: str
) -> None:
    status = ReleaseStatus.PENDING if cause == "NOT_APPROVED" else ReleaseStatus.APPROVED
    rk, _ = fake.add_release(1, GENUINE, status)
    if cause == "PUBLISHER_SUSPENDED":
        fake.publisher_status = PublisherStatus.SUSPENDED
    name = "NovaEditor-1.0.0-setup.cmd"
    sid = _stage_and_verify(gk, clock, drop(cfg, name, GENUINE, fake.manifest(rk, name).to_json()))
    row = gk.spool.staged(sid)
    assert row is not None and (row.state, row.verdict) == ("HELD", cause)
    assert (cfg.staging_dir / sid / name).is_file()
    result = row.result
    assert result is not None and result["dimensions"]["authenticity"] == "VALID"


def test_agent_014_unavailable_is_pending_chain_and_install_refuses(cfg: AgentConfig, gk: Gatekeeper,
                                                                     fake: FakeChain, clock: ManualClock) -> None:  # fmt: skip
    rk, _ = fake.add_release(1, GENUINE, ReleaseStatus.APPROVED)
    fake.down = True
    name = "NovaEditor-1.0.0-setup.cmd"
    sid = _stage_and_verify(gk, clock, drop(cfg, name, GENUINE, fake.manifest(rk, name).to_json()))
    row = gk.spool.staged(sid)
    assert row is not None and (row.state, row.verdict) == ("PENDING_CHAIN", "VERIFICATION_UNAVAILABLE")
    ran: list[Path] = []
    outcome = Installer(gk, None, b"\x01" * 32, runner=lambda p: ran.append(p) or 0).install(sid)
    assert outcome.exit_code == EXIT_REFUSED and ran == []  # fail closed, no cached verdict
    assert "unreachable" in outcome.message


def test_agent_015_trusted_stays_staged_with_events_and_outbox(cfg: AgentConfig, gk: Gatekeeper, fake: FakeChain,
                                                               clock: ManualClock) -> None:  # fmt: skip
    rk, file_hash = fake.add_release(1, GENUINE, ReleaseStatus.APPROVED)
    name = "NovaEditor-1.0.0-setup.cmd"
    sid = _stage_and_verify(gk, clock, drop(cfg, name, GENUINE, fake.manifest(rk, name).to_json()))
    row = gk.spool.staged(sid)
    assert row is not None and (row.state, row.verdict, row.file_hash) == ("TRUSTED", "TRUSTED", file_hash)
    assert (cfg.staging_dir / sid / name).is_file()
    types = [json.loads(r["canonical_json"])["eventType"] for r in gk.spool.events(1)]
    assert types == ["INSTALLER_DETECTED", "VERIFICATION_RESULT"]
    texts = [r["canonical_json"] for r in gk.spool.events(1)]
    assert hashchain.first_break(DEVICE, 1, texts) is None  # the spool chain verifies from genesis
    result_event = payloads(gk.spool, "VERIFICATION_RESULT")[0]
    assert result_event["releaseKey"] == rk and result_event["installerState"] == "TRUSTED"
    item = gk.spool.due_outbox("9999-01-01T00:00:00.000000Z")[0]
    body = json.loads(item["payload_json"])
    assert item["kind"] == "VERIFICATION" and item["idempotency_key"] == result_event["resultId"]
    assert (body["stagingId"], body["fileHash"], body["installerState"], body["deviceId"]) == (
        sid, file_hash, "TRUSTED", DEVICE,
    )  # fmt: skip


def test_agent_017_reverification_schedule(cfg: AgentConfig, gk: Gatekeeper, fake: FakeChain,
                                           clock: ManualClock, spool: Spool) -> None:  # fmt: skip
    rk, _ = fake.add_release(1, GENUINE, ReleaseStatus.PENDING)
    name = "NovaEditor-1.0.0-setup.cmd"
    sid = _stage_and_verify(gk, clock, drop(cfg, name, GENUINE, fake.manifest(rk, name).to_json()))
    assert gk.due_for_reverify() == []  # prime the block poll; nothing due yet
    clock.advance(30)
    assert gk.due_for_reverify() == []
    clock.advance(31)  # 60 s after the last verification
    assert gk.due_for_reverify() == [sid]
    gk.tick()
    # a new block (the approval) triggers re-verification before the 60 s timer
    fake.set_status(rk, ReleaseStatus.APPROVED)
    clock.advance(gk.t.block_poll_s + 0.1)
    gk.tick()
    row = gk.spool.staged(sid)
    assert row is not None and row.state == "TRUSTED"

    # PENDING_CHAIN is retried every 30 s; recovery gives the real verdict
    fake.down = True
    other = _stage_and_verify(gk, clock, drop(cfg, "second.cmd", GENUINE + b"REM 2\r\n"))
    assert gk.spool.staged(other).state == "PENDING_CHAIN"  # type: ignore[union-attr]
    clock.advance(29)
    assert other not in gk.due_for_reverify()
    fake.down = False
    clock.advance(1.1)
    gk.tick()
    assert gk.spool.staged(other).state == "QUARANTINED"  # type: ignore[union-attr]  # an unknown release

    # the operator trigger (blockos-agent status --reverify) forces an immediate pass
    rk2, _ = fake.add_release(2, b"@echo v2\r\n", ReleaseStatus.PENDING)
    held = _stage_and_verify(
        gk, clock, drop(cfg, "v2.cmd", b"@echo v2\r\n", fake.manifest(rk2, "v2.cmd").to_json())
    )
    gk.request_reverify()
    assert held in gk.due_for_reverify()
    assert gk.due_for_reverify() == []  # handled once
