"""M3 demo steps (docs/11 DEMO-2 Part B, DEMO-3, DEMO-4, DEMO-5), driven through a running `blockos-agent run`.

Every check reads observable state (docs/24 section 6): the agent spool, the backend read models and alerts,
chain-backed API reads, the installer's real effect on disk, and the Trust Graph.
"""

from __future__ import annotations

import os
import tempfile
from pathlib import Path
from typing import Any

from _agents import AgentProcess, config, drop_dir, test_config
from _demo import LOCK, ApiFailure, call, cli, key_path, login, wait_action, wait_for
from _demo_steps import PUB, SW, _ok
from blockos_core import ids
from demo_drop import DROP, drop, manifest_path

Row = tuple[str, str, str]
DEVICE = "LAB-PC-01"
STATE: dict[str, Any] = {}
APP_DIR = Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "BlockOS" / "demo-apps" / "NovaEditor"
OUTCOMES = ("TRUSTED", "HELD", "QUARANTINED", "PENDING_CHAIN")


def _known(agent: AgentProcess) -> set[str]:
    return {r.staging_id for r in agent.staged()}


def _verification(token: str, staging_id: str, state: str) -> dict[str, Any]:
    def find() -> dict[str, Any] | None:
        items = call("GET", f"/verifications?deviceId={DEVICE}&limit=200", token)["items"]
        return next((v for v in items if v["stagingId"] == staging_id and v["installerState"] == state), None)

    return dict(wait_for(find, timeout=30, what=f"verification {staging_id} {state} uploaded"))


def _alert(token: str, rule: str, status: str = "OPEN") -> dict[str, Any] | None:
    items = call("GET", f"/alerts?deviceId={DEVICE}&rule={rule}", token)["items"]
    return next((a for a in items if a["status"] == status), None)


def _dims(result: dict[str, Any] | None) -> tuple[Any, ...]:
    d = (result or {}).get("dimensions") or {}
    return (d.get("authenticity"), (d.get("currentTrust") or {}).get("publisherStatus"),
            (d.get("currentTrust") or {}).get("keyStatus"), (d.get("approval") or {}).get("releaseStatus"))  # fmt: skip


def _drop_and_wait(agent: AgentProcess, variant: str) -> Any:
    known = _known(agent)
    drop(variant, drop_dir(DEVICE))
    return agent.wait_new(known, OUTCOMES)


# ---------------------------------------------------------------- DEMO-2 Part B
def demo2b_held(agent: AgentProcess) -> list[Row]:
    token = login("secadmin")
    row = _drop_and_wait(agent, "genuine-1.0.0")
    STATE["2b"] = row.staging_id
    rows = [("gatekeeper: NotApproved -> HELD", _ok((row.state, row.verdict) == ("HELD", "NOT_APPROVED")),
             f"{row.state} {row.verdict} ({row.staging_id})")]  # fmt: skip
    rows.append(("dimensions VALID / ACTIVE / ACTIVE / PENDING",
                 _ok(_dims(row.result) == ("VALID", "ACTIVE", "ACTIVE", "PENDING")), str(_dims(row.result))))  # fmt: skip
    v = _verification(token, row.staging_id, "HELD")
    rows.append(("SCR-17 row uploaded (API-INGEST-03)", _ok(v["verdict"] == "NOT_APPROVED"), v["resultId"]))
    held = wait_for(lambda: _alert(token, "ALR-08"), timeout=15, what="ALR-08")
    rows.append(("ALR-08 WARNING 'Installer held'", _ok(held["severity"] == "WARNING"), held["title"]))
    return rows


def demo2b_install(agent: AgentProcess) -> list[Row]:
    token = login("secadmin")
    sid = STATE["2b"]
    code, out = agent.cli("--config", str(test_config(DEVICE)), "status", "--reverify")
    rows = [("blockos-agent status --reverify", _ok(code == 0), out.splitlines()[0] if out else "")]
    row = agent.wait_state(sid, ("TRUSTED", "QUARANTINED"))
    rows.append(
        ("re-verified after approval: TRUSTED", _ok(row.state == "TRUSTED"), f"{row.state} {row.verdict}")
    )
    resolved = wait_for(lambda: _alert(token, "ALR-08", "RESOLVED"), timeout=30, what="ALR-08 auto-resolved")
    rows.append(("ALR-08 auto-resolved", "PASS", resolved.get("resolution") or ""))
    code, out = agent.install(sid)
    rows.append(("blockos install -> exit 0 + recordInstallation", _ok(code == 0 and "recordInstallation tx" in out),
                 out.splitlines()[-1][:120] if out else f"exit {code}"))  # fmt: skip
    rk = ids.release_key(SW, 1)
    inst = wait_for(lambda: next((i for i in call("GET", f"/devices/{DEVICE}/installations", token)["items"]
                                  if i["releaseKey"] == rk and i["verificationCode"] == "TRUSTED"), None),
                    timeout=30, what="InstallationRecorded indexed")  # fmt: skip
    rows.append(("InstallationRecorded indexed (TEST-INT-011)", "PASS", f"tx {inst['txHash']}"))
    version = (APP_DIR / "version.txt").read_text().strip() if (APP_DIR / "version.txt").exists() else None
    rows.append(("installer ran: NovaEditor 1.0.0 on disk", _ok(version == "1.0.0"), str(version)))
    graph = call("GET", "/trust-graph", token)
    edge = (f"release:{rk}", f"device:{DEVICE}", "installed-on")
    found = any((e["source"], e["target"], e["type"]) == edge for e in graph["edges"])
    rows.append(("SCR-06: release -> LAB-PC-01", _ok(found), "installed-on edge"))
    return rows


# ---------------------------------------------------------------- DEMO-3
def demo3(agent: AgentProcess) -> list[Row]:
    token = login("secadmin")
    genuine = LOCK["artefacts"]["demo/artefacts/NovaEditor-1.0.0-setup.cmd"]
    row = _drop_and_wait(agent, "tampered-1.0.0")
    rows = [("tampered 1.0.0 -> HASH_MISMATCH -> QUARANTINED",
             _ok((row.state, row.verdict) == ("QUARANTINED", "HASH_MISMATCH")), f"{row.state} {row.verdict}")]  # fmt: skip
    quarantined = config(DEVICE).quarantine_dir / row.staging_id / "quarantine.json"
    rows.append(("quarantine.json written", _ok(quarantined.is_file()), str(quarantined)))
    alert = wait_for(lambda: _alert(token, "ALR-01"), timeout=30, what="ALR-01")
    rows.append(("ALR-01 CRITICAL with expected and actual hash",
                 _ok(alert["severity"] == "CRITICAL" and genuine in alert["description"] and (row.file_hash or "?")
                     in alert["description"]), alert["title"]))  # fmt: skip
    code, out = agent.install(row.staging_id)
    rows.append(
        (
            "blockos install refused (exit 2)",
            _ok(code == 2 and "File integrity check failed" in out),
            out[:120],
        )
    )
    edited = _drop_and_wait(agent, "tampered-1.0.0-edited-manifest")
    rows.append(("edited manifest -> BAD_SIGNATURE -> QUARANTINED",
                 _ok((edited.state, edited.verdict) == ("QUARANTINED", "BAD_SIGNATURE")), f"{edited.verdict}"))  # fmt: skip
    alert2 = wait_for(lambda: _alert(token, "ALR-02"), timeout=30, what="ALR-02")
    rows.append(("ALR-02 CRITICAL", _ok(alert2["severity"] == "CRITICAL"), alert2["title"]))
    return rows


# ---------------------------------------------------------------- DEMO-4
def prepare_fake_manifest() -> list[Row]:
    """Stage 5: ShadowWare signs a manifest claiming SW-001 #3 (docs/11 section 2.4)."""
    c = cli()
    out = manifest_path("NovaEditor-1.2.0-setup.cmd", fake=True)
    DROP.mkdir(parents=True, exist_ok=True)
    fake = Path(__file__).resolve().parents[1] / "demo" / "artefacts" / "fake" / "NovaEditor-1.2.0-setup.cmd"
    code, _data, err = c.run("sign", "--software", SW, "--seq", "3", "--version", "1.2.0", "--file", str(fake),
                             "--out", str(out), "--key", str(key_path("ShadowWare")), *c.chain_args())  # fmt: skip
    return [
        (
            "ShadowWare fake 1.2.0 manifest prepared",
            _ok(code == 0 and out.is_file()),
            err.strip()[:100] or str(out),
        )
    ]


def demo4(agent: AgentProcess) -> list[Row]:
    token = login("secadmin")
    rows = prepare_fake_manifest()
    row = _drop_and_wait(agent, "fake-1.2.0")
    rows.append(("fake 1.2.0 -> UNKNOWN_RELEASE -> QUARANTINED",
                 _ok((row.state, row.verdict) == ("QUARANTINED", "UNKNOWN_RELEASE")), f"{row.state} {row.verdict}"))  # fmt: skip
    rows.append(("authenticity INVALID (signer not in any history)", _ok(_dims(row.result)[0] == "INVALID"),
                 str(_dims(row.result))))  # fmt: skip
    alert = wait_for(lambda: _alert(token, "ALR-03"), timeout=30, what="ALR-03")
    rows.append(("ALR-03 HIGH", _ok(alert["severity"] == "HIGH"), alert["title"]))
    c = cli()
    code, _data, err = c.run("release", "--manifest", str(manifest_path("NovaEditor-1.2.0-setup.cmd", fake=True)),
                             "--key", str(key_path("ShadowWare")), *c.chain_args())  # fmt: skip
    rows.append(("ShadowWare registerRelease reverts BLK-CHAIN-122", _ok(code != 0 and "BLK-CHAIN-122" in err),
                 err.strip().splitlines()[-1][:120] if err.strip() else f"exit {code}"))  # fmt: skip
    rows.append(_shadow_register_publisher())
    return rows


def _shadow_register_publisher() -> Row:
    from blockos_core.errors import BlockOSError
    from blockos_core.signing import address_of, load_keystore
    from blockos_publish.chainio import ChainIO

    c = cli()
    key = load_keystore(key_path("ShadowWare"), "blockos-demo-only")
    try:
        ChainIO(c.rpc, c.deployments).send(key, "PublisherRegistry", "registerPublisher",
                                           ids.to_bytes32("PUB-666"), "ShadowWare", b"\x00" * 32, address_of(key))  # fmt: skip
    except BlockOSError as exc:
        code = str(exc.details.get("code"))
        return (
            "ShadowWare registerPublisher reverts BLK-AUTH-006",
            _ok(code == "BLK-AUTH-006"),
            f"{exc.code} {code}",
        )
    return ("ShadowWare registerPublisher reverts BLK-AUTH-006", "FAIL", "transaction was accepted")


# ---------------------------------------------------------------- DEMO-5
def publish_110() -> list[Row]:
    """DEMO-5 steps 1-2: sign and release 1.1.0 as #2 (previousReleaseKey read from chain), then approve."""
    c = cli()
    key_a = str(key_path("PUB-001/KEY-A"))
    file = Path(__file__).resolve().parents[1] / "demo" / "artefacts" / "NovaEditor-1.1.0-setup.cmd"
    DROP.mkdir(parents=True, exist_ok=True)
    out = manifest_path(file.name)
    code, _s, err = c.run("sign", "--software", SW, "--seq", "2", "--version", "1.1.0", "--file", str(file),
                          "--out", str(out), "--key", key_a, *c.chain_args())  # fmt: skip
    rows = [("CLI sign 1.1.0 (#2)", _ok(code == 0), err.strip()[:100] or str(out))]
    code, released, err = c.run("release", "--manifest", str(out), "--key", key_a, *c.chain_args())
    rk = ids.release_key(SW, 2)
    rows.append(("CLI release #2 PENDING, linked to #1",
                 _ok(code == 0 and released is not None and released["releaseKey"] == rk), err.strip()[:100] or rk))  # fmt: skip
    token = login("secadmin")
    wait_for(lambda: any(r["releaseKey"] == rk for r in call("GET", "/releases?status=PENDING", token)["items"]),
             what="release #2 indexed")  # fmt: skip
    action = wait_action(token, call("POST", f"/releases/{rk}/approve", token, {}, idempotent=True)["id"])
    rows.append(
        ("approveRelease #2 CONFIRMED", _ok(action["status"] == "CONFIRMED"), f"tx {action['txHash']}")
    )
    return rows


def demo5(agent: AgentProcess) -> list[Row]:
    token = login("secadmin")
    rows = publish_110()
    row = _drop_and_wait(agent, "genuine-1.1.0")
    result = row.result or {}
    rows.append(("1.1.0 -> TRUSTED (UPDATE 1 -> 2)",
                 _ok(row.state == "TRUSTED" and result.get("updateKind") == "UPDATE"
                     and result.get("installedSequence") == 1 and result.get("releaseSequence") == 2),
                 f"{row.verdict} {result.get('updateKind')} {result.get('installedSequence')}->{result.get('releaseSequence')}"))  # fmt: skip
    code, _out = agent.install(row.staging_id)
    version = (APP_DIR / "version.txt").read_text().strip() if (APP_DIR / "version.txt").exists() else None
    rows.append(("blockos install 1.1.0 -> exit 0, 1.1.0 on disk", _ok(code == 0 and version == "1.1.0"),
                 f"exit {code}, version {version}"))  # fmt: skip
    old = _drop_and_wait(agent, "genuine-1.0.0")
    rows.append(("re-dropped 1.0.0 -> DOWNGRADE -> QUARANTINED",
                 _ok((old.state, old.verdict) == ("QUARANTINED", "DOWNGRADE")), f"{old.state} {old.verdict}"))  # fmt: skip
    rows.append(("user message names the downgrade", _ok("downgrade" in ((old.result or {}).get("userMessage") or "")),
                 ((old.result or {}).get("userMessage") or "")[:100]))  # fmt: skip
    alert = wait_for(lambda: _alert(token, "ALR-07"), timeout=30, what="ALR-07")
    rows.append(("ALR-07 HIGH 'Downgrade attempt blocked'", _ok(alert["severity"] == "HIGH"), alert["title"]))
    return rows


# ---------------------------------------------------------------- seeding (no running agent)
def install_in_process(variant: str, device: str = DEVICE) -> list[Row]:
    """Seeding: install on a device (agent not running) with the real gatekeeper + `blockos install` code path."""
    from blockos_agent.chain import AgentChain
    from blockos_agent.gatekeeper import Gatekeeper
    from blockos_agent.identity import load_identity
    from blockos_agent.install import Installer
    from blockos_agent.spool import Spool

    cfg = config(device)
    path = drop(variant, Path(tempfile.mkdtemp(prefix="blockos-seed-")))
    spool = Spool(cfg.spool_path)
    try:
        chain = AgentChain(cfg)
        outcome = Installer(Gatekeeper(cfg, spool, chain.reader), chain, load_identity(cfg).key).install(
            str(path)
        )
    finally:
        spool.close()
    return [(f"install {variant} on {device}", _ok(outcome.exit_code == 0 and outcome.record is not None),
             outcome.message[:120])]  # fmt: skip


__all__ = ["PUB", "ApiFailure"]
