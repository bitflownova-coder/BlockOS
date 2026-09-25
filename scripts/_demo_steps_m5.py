"""DEMO-7 Part A certification (docs/11 DEMO-7 steps 1, 2 and 4, plus a forensic run through API-FOR-10; M5 gate).

Every check reads observable state: the agent's spool, the chain (via API-AUDIT-04's fresh getBatch), the backend
read model and the forensic run. Part B (investigation workflow, report, custody) is certified at the M6 gate.
"""

from __future__ import annotations

import json
import subprocess
import sys
from collections import Counter
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from _agents import AgentProcess, test_config, watched_dir
from _common import REPO_ROOT, VENV_PY
from _demo import call, login, wait_for
from blockos_agent.spool import Spool
from blockos_core import canonical
from demo_generate_events import TARGET
from demo_generate_events import plan as event_plan

Row = tuple[str, str, str]
DEVICE = "LAB-PC-01"
COUNT = 100
KIND = {"create": "FILE_CREATED", "modify": "FILE_MODIFIED", "delete": "FILE_DELETED"}


def _ok(cond: bool) -> str:
    return "PASS" if cond else "FAIL"


def _spool_events(agent: AgentProcess) -> list[dict[str, Any]]:
    spool = Spool(agent.cfg.spool_path)
    try:
        epoch = int(spool.get("epoch", "1") or 1)
        return [{"seq": r["seq"], **json.loads(r["canonical_json"])} for r in spool.events(epoch)]
    finally:
        spool.close()


def _file_events(agent: AgentProcess, since_seq: int) -> Counter[tuple[str, str]]:
    return Counter((e["eventType"], Path(e["payload"]["path"]).name) for e in _spool_events(agent)
                   if e["seq"] > since_seq and e["eventType"] in KIND.values())  # fmt: skip


def demo7a(agent: AgentProcess) -> list[Row]:
    rows: list[Row] = []
    folder = watched_dir(DEVICE)
    start_seq = max((e["seq"] for e in _spool_events(agent)), default=0)
    started = datetime.now(UTC)

    # step 1: 100 file operations at 600 ms (> the 500 ms debounce), including demo-042.txt
    gen = subprocess.run([str(VENV_PY), str(REPO_ROOT / "scripts" / "demo_generate_events.py"), "--device", DEVICE,
                          "--count", str(COUNT), "--dir", str(folder)], capture_output=True, text=True, check=False)  # fmt: skip
    rows.append(
        ("demo_generate_events (100 operations)", _ok(gen.returncode == 0), gen.stdout.strip()[-120:])
    )
    expected = Counter((KIND[op], name) for op, name in event_plan(COUNT))
    try:
        wait_for(lambda: not (expected - _file_events(agent, start_seq)), timeout=30, what="watchdog events")
        got = _file_events(agent, start_seq)
        rows.append(("every operation chained by the watchdog collector", "PASS",
                     f"{sum(expected.values())} expected, {sum(got.values())} FILE_* events"))  # fmt: skip
    except TimeoutError:
        missing = expected - _file_events(agent, start_seq)
        rows.append(
            ("every operation chained by the watchdog collector", "FAIL", f"missing {dict(missing)}"[:160])
        )
        return rows
    # only file events carry `path`; an elevated agent also chains logon/process events in between
    target = next(e for e in _spool_events(agent) if e["seq"] > start_seq and e["eventType"] == "FILE_CREATED"
                  and Path(e["payload"]["path"]).name == TARGET)  # fmt: skip
    seq = int(target["seq"])

    # step 2: seal-now -> the running agent seals and anchors; the backend confirms from the chain
    code, out = agent.cli("--config", str(test_config(DEVICE)), "seal-now")
    rows.append(("blockos-agent seal-now", _ok(code == 0), out[-100:]))
    token = login("investigator")

    def anchored() -> dict[str, Any] | None:
        items = call("GET", f"/audit/batches?deviceId={DEVICE}&limit=200", token)["items"]
        return next((b for b in items if b["firstSeq"] <= seq <= b["lastSeq"] and b["chainConfirmed"]), None)

    try:
        batch = wait_for(anchored, timeout=90, what="the batch holding demo-042.txt anchored and confirmed")
    except TimeoutError as exc:
        rows.append(("batch ANCHORED and chain-confirmed", "FAIL", str(exc)))
        return rows
    detail = call("GET", f"/audit/batches/{batch['batchId']}", token)
    rows.append(("batch ANCHORED; fresh getBatch matches the read model", _ok(detail["match"] is True),
                 f"batch seq {batch['firstSeq']}-{batch['lastSeq']}, tx {str(batch['anchorTxHash'])[:12]}…"))  # fmt: skip
    stored = call("GET", f"/audit/events/{DEVICE}/{batch['epoch']}/{seq}", token)
    rows.append(
        (
            "demo-042.txt ingested by the backend",
            _ok(stored["payload"]["path"].endswith(TARGET)),
            f"seq {seq}",
        )
    )

    # step 4: a malicious DBA rewrites the evidence row (the chain is never touched)
    tamper = subprocess.run([str(VENV_PY), str(REPO_ROOT / "scripts" / "demo_tamper.py"), "--device", DEVICE,
                             "--epoch", str(batch["epoch"]), "--mode", "modify", "--match-path", TARGET,
                             "--set-path", "demo-042-harmless.txt"], capture_output=True, text=True, check=False)  # fmt: skip
    rows.append(("demo_tamper --mode modify demo-042.txt", _ok(tamper.returncode == 0),
                 (tamper.stdout or tamper.stderr).strip()[-120:]))  # fmt: skip
    now_shown = call("GET", f"/audit/events/{DEVICE}/{batch['epoch']}/{seq}", token)["payload"]["path"]
    rows.append(("the database now shows the harmless name", _ok(now_shown.endswith("demo-042-harmless.txt")),
                 Path(now_shown).name))  # fmt: skip

    # forensic run (API-FOR-10): localised at the exact seq, batch TAMPERED against the on-chain root
    body = {"deviceId": DEVICE, "epoch": batch["epoch"],
            "windowStart": canonical.format_timestamp(started - timedelta(minutes=30)),
            "windowEnd": canonical.format_timestamp(datetime.now(UTC) + timedelta(minutes=5))}  # fmt: skip
    run_id = call("POST", "/forensics/verify", token, body)["runId"]

    def completed() -> dict[str, Any] | None:
        run = call("GET", f"/forensic-runs/{run_id}?status=TAMPERED", token)
        return run if run["run"]["completedAt"] else None

    run = wait_for(completed, timeout=60, what="forensic run")
    status = {e["seq"]: e["status"] for e in run["events"]["items"]}
    tampered_batch = next((b for b in run["batches"] if b["batchId"] == batch["batchId"]), {})
    rows.append(("forensic run overall TAMPERED", _ok(run["run"]["overallStatus"] == "TAMPERED"),
                 f"first anomaly seq {run['run']['summary'].get('firstAnomalySeq')}"))  # fmt: skip
    first_anomaly = run["run"]["summary"].get("firstAnomalySeq")
    rows.append((f"✕ TAMPERED at the exact seq of demo-042.txt ({seq}); every earlier event VERIFIED",
                 _ok(status.get(seq) == "TAMPERED" and first_anomaly == seq),
                 f"seq {seq}: {status.get(seq)}, first anomaly {first_anomaly}"))  # fmt: skip
    rows.append(("batch TAMPERED: on-chain root ≠ computed root",
                 _ok(tampered_batch.get("status") == "TAMPERED"
                     and tampered_batch.get("onchainRoot") != tampered_batch.get("computedRoot")),
                 f"on-chain {str(tampered_batch.get('onchainRoot'))[:10]}… computed "
                 f"{str(tampered_batch.get('computedRoot'))[:10]}…"))  # fmt: skip
    proof = call("GET", f"/audit/batches/{batch['batchId']}/proof/{seq}", token)
    rows.append(("Merkle proof does not verify against the on-chain root", _ok(proof["valid"] is False),
                 f"computed {proof['computedRoot'][:10]}… on-chain {proof['onchainRoot'][:10]}…"))  # fmt: skip
    alr17 = [
        a for a in call("GET", "/alerts?rule=ALR-17", login("secadmin"))["items"] if a["deviceId"] == DEVICE
    ]
    rows.append(
        ("ALR-17 TAMPER_DETECTED raised", _ok(bool(alr17)), alr17[0]["title"][:80] if alr17 else "none")
    )
    return rows


if __name__ == "__main__":  # pragma: no cover - run through certify_demo
    sys.exit("run: python scripts/certify_demo.py --demos 7A")
