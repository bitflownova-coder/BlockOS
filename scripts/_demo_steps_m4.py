"""DEMO-6 (docs/11): revocation — a valid signature that is no longer trusted, recovery, release revocation and
suspension. Driven through a running `blockos-agent run` on LAB-PC-01; LAB-PC-02 holds an installed copy.

Every check reads observable state (docs/24 section 6): relayer actions CONFIRMED, agent spool verdicts, the
re-evaluation job's ALR-10 on both devices, the Trust Graph, provenance and the chain-backed /verify.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from _agents import AgentProcess, test_config
from _demo import LOCK, call, cli, key_path, login, wait_action, wait_for
from _demo_steps import PUB, SW, _ok
from _demo_steps_m3 import _drop_and_wait, install_in_process
from blockos_core import ids
from demo_drop import DROP, manifest_path

Row = tuple[str, str, str]
DEVICES = ("LAB-PC-01", "LAB-PC-02")
KEY_A = LOCK["fixtureKeys"]["PUB-001/KEY-A"]
KEY_B = LOCK["fixtureKeys"]["PUB-001/KEY-B"]
RK1, RK2, RK3 = (ids.release_key(SW, n) for n in (1, 2, 3))
ARTEFACTS = Path(__file__).resolve().parents[1] / "demo" / "artefacts"


def _action(token: str, path: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
    return wait_action(token, call("POST", path, token, body or {}, idempotent=True)["id"])


def _alr10(token: str, device: str, status: str) -> dict[str, Any] | None:
    items = call("GET", f"/alerts?deviceId={device}&rule=ALR-10", token)["items"]
    return next((a for a in items if a["status"] == status and a["relatedReleaseKey"] == RK2), None)


def _dims(row: Any) -> tuple[Any, ...]:
    d = (row.result or {}).get("dimensions") or {}
    return (d.get("authenticity"), (d.get("currentTrust") or {}).get("keyStatus"),
            (d.get("approval") or {}).get("releaseStatus"))  # fmt: skip


def prepare_stage6() -> list[Row]:
    """Stage 6 precondition: #2 (1.1.0) installed on LAB-PC-02 as well (LAB-PC-01 installed it in DEMO-5)."""
    token = login("secadmin")
    installed = [i for i in call("GET", "/devices/LAB-PC-02/installations", token)["items"]
                 if i["releaseKey"] == RK2 and i["verificationCode"] == "TRUSTED"]  # fmt: skip
    return (
        [("1.1.0 on LAB-PC-02", "PASS", "already installed")]
        if installed
        else install_in_process("genuine-1.1.0", "LAB-PC-02")
    )


def publish_120() -> list[Row]:
    """DEMO-6 step 1: sign and release 1.2.0 as #3 with KEY-A; secadmin approves it."""
    c = cli()
    key_a = str(key_path("PUB-001/KEY-A"))
    file = ARTEFACTS / "NovaEditor-1.2.0-setup.cmd"
    DROP.mkdir(parents=True, exist_ok=True)
    out = manifest_path(file.name)
    code, _s, err = c.run("sign", "--software", SW, "--seq", "3", "--version", "1.2.0", "--file", str(file),
                          "--out", str(out), "--key", key_a, *c.chain_args())  # fmt: skip
    rows = [("CLI sign 1.2.0 (#3) with KEY-A", _ok(code == 0), err.strip()[:100] or str(out))]
    code, released, err = c.run("release", "--manifest", str(out), "--key", key_a, *c.chain_args())
    rows.append(("CLI release #3", _ok(code == 0 and released is not None and released["releaseKey"] == RK3),
                 err.strip()[:100] or RK3))  # fmt: skip
    token = login("secadmin")
    wait_for(lambda: any(r["releaseKey"] == RK3 for r in call("GET", "/releases?status=PENDING", token)["items"]),
             what="release #3 indexed")  # fmt: skip
    rows.append(
        (
            "approveRelease #3 CONFIRMED",
            _ok(_action(token, f"/releases/{RK3}/approve")["status"] == "CONFIRMED"),
            "",
        )
    )
    return rows


def rotate_keys() -> list[Row]:
    """DEMO-6 step 2: addKey KEY-B, then revokeKey KEY-A (COMPROMISED, replacement KEY-B)."""
    token = login("secadmin")
    added = _action(token, f"/publishers/{PUB}/keys", {"keyAddress": KEY_B})
    revoked = _action(token, f"/publishers/{PUB}/keys/{KEY_A}/revoke",
                      {"reason": "COMPROMISED", "replacementAddress": KEY_B})  # fmt: skip
    return [("addKey KEY-B CONFIRMED", _ok(added["status"] == "CONFIRMED"), f"tx {added.get('txHash')}"),
            ("revokeKey KEY-A (COMPROMISED -> KEY-B) CONFIRMED", _ok(revoked["status"] == "CONFIRMED"),
             f"tx {revoked.get('txHash')}")]  # fmt: skip


def resign_and_reapprove(token: str) -> list[Row]:
    """DEMO-6 step 5 (resign with KEY-B) and step 6 (re-approve)."""
    c = cli()
    code, data, err = c.run(
        "resign", "--release", RK2, "--key", str(key_path("PUB-001/KEY-B")), *c.chain_args()
    )
    rows = [("blockos-publish resign #2 with KEY-B -> PENDING",
             _ok(code == 0 and data is not None and data["status"] == "PENDING"
                 and [a.lower() for a in data["signerHistory"]] == [KEY_A.lower(), KEY_B.lower()]),
             err.strip()[:100] or str((data or {}).get("txHash")))]  # fmt: skip
    return rows


def demo6(agent: AgentProcess) -> list[Row]:
    token = login("secadmin")
    rows = prepare_stage6() + publish_120() + rotate_keys()
    # step 3: the re-evaluation job raises ALR-10 for both devices; the Trust Graph shows KEY-A revoked
    for device in DEVICES:
        alert = wait_for(lambda d=device: _alr10(token, d, "OPEN"), timeout=45, what=f"ALR-10 on {device}")
        rows.append((f"ALR-10 on {device}", _ok("KEY_REVOKED" in alert["title"] and alert["severity"] == "HIGH"),
                     alert["title"]))  # fmt: skip
    graph = call("GET", "/trust-graph", token)
    key_node = next((n for n in graph["nodes"] if n["id"] == f"key:{KEY_A.lower()}"), {})
    rows.append(
        ("SCR-06 KEY-A node REVOKED", _ok(key_node.get("status") == "REVOKED"), str(key_node.get("status")))
    )
    # step 4: re-dropping 1.1.0 -> authenticity VALID, key REVOKED -> KEY_REVOKED
    row = _drop_and_wait(agent, "genuine-1.1.0")
    rows.append(("1.1.0 -> KEY_REVOKED (authenticity VALID, key REVOKED)",
                 _ok(row.verdict == "KEY_REVOKED" and _dims(row)[:2] == ("VALID", "REVOKED")),
                 f"{row.state} {row.verdict} {_dims(row)}"))  # fmt: skip
    # step 5: re-sign with KEY-B -> NOT_APPROVED (HELD); the KEY-A manifest stays valid (signer history)
    rows += resign_and_reapprove(token)
    held = _drop_and_wait(agent, "genuine-1.1.0")
    rows.append(("after re-sign: NOT_APPROVED (HELD)", _ok((held.state, held.verdict) == ("HELD", "NOT_APPROVED")),
                 f"{held.state} {held.verdict}"))  # fmt: skip
    # step 6: re-approve -> TRUSTED; ALR-10 auto-resolves on both devices; provenance shows the markers
    rows.append(("approveRelease #2 again CONFIRMED",
                 _ok(_action(token, f"/releases/{RK2}/approve")["status"] == "CONFIRMED"), ""))  # fmt: skip
    agent.cli("--config", str(test_config("LAB-PC-01")), "status", "--reverify")
    trusted = agent.wait_state(held.staging_id, ("TRUSTED",), timeout=70)
    rows.append(
        ("re-verified: TRUSTED", _ok(trusted.state == "TRUSTED"), f"{trusted.state} {trusted.verdict}")
    )
    for device in DEVICES:
        resolved = wait_for(
            lambda d=device: _alr10(token, d, "RESOLVED"), timeout=45, what=f"ALR-10 resolved on {device}"
        )
        rows.append((f"ALR-10 auto-resolved on {device}", "PASS", resolved.get("resolution") or ""))
    events = {
        e["type"]
        for e in call("GET", f"/software/{SW}/provenance", token)["events"]
        if e["releaseKey"] == RK2
    }
    rows.append(("SCR-07 #2: key revoked, re-signed, approved",
                 _ok({"SIGNER_KEY_REVOKED", "RESIGNED", "APPROVED"} <= events), ", ".join(sorted(events))))  # fmt: skip
    # step 7: revoke release #3 (VULNERABLE) -> dropping 1.2.0 gives RELEASE_REVOKED
    rows.append(("revokeRelease #3 VULNERABLE CONFIRMED",
                 _ok(_action(token, f"/releases/{RK3}/revoke", {"reason": "VULNERABLE"})["status"] == "CONFIRMED"), ""))  # fmt: skip
    r120 = _drop_and_wait(agent, "genuine-1.2.0")
    rows.append(("1.2.0 -> RELEASE_REVOKED", _ok((r120.state, r120.verdict) == ("QUARANTINED", "RELEASE_REVOKED")),
                 f"{r120.state} {r120.verdict}"))  # fmt: skip
    # step 8: suspend -> PUBLISHER_SUSPENDED (HELD); reinstate -> TRUSTED
    rows.append(("suspendPublisher CONFIRMED",
                 _ok(_action(token, f"/publishers/{PUB}/suspend")["status"] == "CONFIRMED"), ""))  # fmt: skip
    susp = _drop_and_wait(agent, "genuine-1.1.0")
    rows.append(("1.1.0 -> PUBLISHER_SUSPENDED (HELD)",
                 _ok((susp.state, susp.verdict) == ("HELD", "PUBLISHER_SUSPENDED")), f"{susp.state} {susp.verdict}"))  # fmt: skip
    rows.append(("reinstatePublisher CONFIRMED",
                 _ok(_action(token, f"/publishers/{PUB}/reinstate")["status"] == "CONFIRMED"), ""))  # fmt: skip
    agent.cli("--config", str(test_config("LAB-PC-01")), "status", "--reverify")
    back = agent.wait_state(susp.staging_id, ("TRUSTED",), timeout=70)
    rows.append(("re-verified after reinstate: TRUSTED", _ok(back.state == "TRUSTED"), f"{back.verdict}"))
    return rows


def seed_stage6() -> list[Row]:
    """seed_demo stage 6: #2 registered, approved and installed on both devices (no running agent)."""
    from _demo_steps_m3 import publish_110

    token = login("secadmin")
    rows: list[Row] = []
    if not any(r["releaseKey"] == RK2 for r in call("GET", f"/software/{SW}/releases", token)["items"]):
        rows += publish_110()
    for device in DEVICES:
        installed = [i for i in call("GET", f"/devices/{device}/installations", token)["items"]
                     if i["releaseKey"] == RK2 and i["verificationCode"] == "TRUSTED"]  # fmt: skip
        rows += (
            [(f"1.1.0 on {device}", "PASS", "already installed")]
            if installed
            else install_in_process("genuine-1.1.0", device)
        )
    return rows


def seed_stage7() -> list[Row]:
    """seed_demo stage 7: the DEMO-6 end state through real transactions (fallback for DEMO-7 rehearsals)."""
    token = login("secadmin")
    rows = publish_120() + rotate_keys() + resign_and_reapprove(token)
    rows.append(
        (
            "approveRelease #2 again",
            _ok(_action(token, f"/releases/{RK2}/approve")["status"] == "CONFIRMED"),
            "",
        )
    )
    rows.append(("revokeRelease #3 VULNERABLE",
                 _ok(_action(token, f"/releases/{RK3}/revoke", {"reason": "VULNERABLE"})["status"] == "CONFIRMED"), ""))  # fmt: skip
    return rows


__all__ = ["RK1", "demo6", "seed_stage6", "seed_stage7"]
