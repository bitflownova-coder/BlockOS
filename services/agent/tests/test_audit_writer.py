"""TEST-AGENT-031: AuditWriter atomicity (concurrent collectors, a crash between insert and commit, no seq gaps or
duplicates) and TEST-CORE-051 for event schemas (invalid events are never chained); overflow counting (docs/06 §2)."""

from __future__ import annotations

import json
import threading
import time

import pytest
from blockos_agent.audit_queue import AuditWriter
from blockos_agent.faults import InjectedFault
from blockos_agent.spool import Spool
from blockos_core import hashchain
from blockos_core.errors import BlockOSError
from blockos_core.events import EventSchemaError, event_types, validate_envelope

from .conftest import DEVICE


def _file_payload(i: int) -> dict[str, object]:
    return {"path": f"C:\\Watched\\f{i}.txt", "isDirectory": False, "sizeBytes": i, "sha256": None}


def test_agent_031_concurrent_collectors_single_writer_no_gaps(spool: Spool) -> None:
    writer = AuditWriter(spool)
    stop = threading.Event()
    writer.start(stop)

    def collector(offset: int) -> None:
        for i in range(50):
            writer.submit("FILE_CREATED", "watchdog", "INFO", _file_payload(offset + i))

    threads = [threading.Thread(target=collector, args=(k * 1000,)) for k in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    writer.drain()
    stop.set()
    rows = spool.events(1)
    assert [r["seq"] for r in rows] == list(range(1, 201))  # contiguous, no duplicates
    paths = [json.loads(r["canonical_json"])["payload"]["path"] for r in rows]
    assert len(set(paths)) == 200  # every submitted event chained exactly once
    assert hashchain.first_break(DEVICE, 1, [r["canonical_json"] for r in rows]) is None


def test_agent_031_crash_between_insert_and_commit_leaves_no_gap(
    spool: Spool, monkeypatch: pytest.MonkeyPatch
) -> None:
    spool.append_event("FILE_CREATED", "watchdog", "INFO", _file_payload(1))
    monkeypatch.setenv("BLOCKOS_TEST_FAULT", "append_after_insert")
    with pytest.raises(InjectedFault):
        spool.append_event("FILE_CREATED", "watchdog", "INFO", _file_payload(2))
    monkeypatch.delenv("BLOCKOS_TEST_FAULT")
    assert [r["seq"] for r in spool.events(1)] == [1] and spool.get("last_seq") == "1"  # rolled back entirely
    spool.append_event("FILE_CREATED", "watchdog", "INFO", _file_payload(2))
    rows = spool.events(1)
    assert [r["seq"] for r in rows] == [1, 2]
    assert hashchain.first_break(DEVICE, 1, [r["canonical_json"] for r in rows]) is None


def test_core_051_event_schemas_reject_invalid_events(spool: Spool) -> None:
    assert len(event_types()) == 19 and "CUSTODY_ACTION" in event_types()
    with pytest.raises(EventSchemaError):  # a required payload field is missing
        spool.append_event(
            "FILE_CREATED", "watchdog", "INFO", {"path": "x", "isDirectory": False, "sizeBytes": 1}
        )
    with pytest.raises(EventSchemaError):  # an unknown extra field
        spool.append_event(
            "FILE_DELETED", "watchdog", "WARNING", {"path": "x", "isDirectory": False, "extra": 1}
        )
    with pytest.raises(EventSchemaError):  # wrong source for the type
        spool.append_event("FILE_DELETED", "registry", "WARNING", {"path": "x", "isDirectory": False})
    with pytest.raises(EventSchemaError):  # USER_LOGON with a filtered-out logon type
        spool.append_event("USER_LOGON", "security_log", "INFO", {"windowsEventId": 4624, "recordId": 1,
                           "targetUser": "u", "targetDomain": "d", "logonType": 3, "sourceIp": None, "logonId": "0x1"})  # fmt: skip
    assert spool.events(1) == [] and spool.get("last_seq") == "0"  # nothing was chained
    env = hashchain.envelope(device_id=DEVICE, epoch=1, seq=1, event_type="AGENT_STOPPED",
                             occurred_at="2026-10-05T10:00:00.000000Z", source="agent", severity="WARNING",
                             payload={"reason": "OPERATOR", "lastSeq": 1}, prev_hash=b"\x00" * 32)  # fmt: skip
    validate_envelope(env)
    with pytest.raises(EventSchemaError):
        validate_envelope(
            {**env, "payload": {"reason": "OPERATOR", "lastSeq": 1.5}}
        )  # floats are never allowed


def test_overflow_drops_only_file_events_and_counts_them(spool: Spool) -> None:
    writer = AuditWriter(spool, max_queue=3)  # writer thread NOT started: the queue fills up
    for i in range(5):
        writer.submit("FILE_MODIFIED", "watchdog", "INFO", {"path": f"f{i}", "sizeBytes": 1, "sha256": None})
    assert writer.overflow_dropped == 2 and writer.depth == 3
    stop = threading.Event()
    writer.start(stop)  # a non-droppable event waits for room instead of being dropped
    writer.submit("AGENT_STOPPED", "agent", "WARNING", {"reason": "OPERATOR", "lastSeq": 0})
    writer.drain()
    stop.set()
    assert [json.loads(r["canonical_json"])["eventType"] for r in spool.events(1)][-1] == "AGENT_STOPPED"


class FlakySpool:
    """append_event fails `failures` times (BLK-AGENT-006, e.g. a locked or full disk), then succeeds."""

    def __init__(self, failures: int) -> None:
        self.failures = failures
        self.attempts = 0
        self.written: list[str] = []

    def append_event(self, event_type: str, *_: object) -> None:
        self.attempts += 1
        if self.attempts <= self.failures:
            raise BlockOSError("BLK-AGENT-006", "spool write failed")
        self.written.append(event_type)


def test_spool_write_failure_is_retried_with_backoff_not_spun() -> None:
    flaky = FlakySpool(failures=2)
    writer = AuditWriter(flaky)  # type: ignore[arg-type]
    stop = threading.Event()
    writer.start(stop)
    writer.submit("FILE_DELETED", "watchdog", "WARNING", _file_payload(1))
    deadline = time.monotonic() + 5
    while not flaky.written and time.monotonic() < deadline:
        time.sleep(0.05)
    assert flaky.written == ["FILE_DELETED"] and flaky.attempts == 3  # 0.5 s + 1 s backoff, then chained
    assert writer.write_failures == 2

    dead = FlakySpool(failures=10**9)
    writer = AuditWriter(dead)  # type: ignore[arg-type]
    stop = threading.Event()
    writer.start(stop)
    writer.submit("FILE_DELETED", "watchdog", "WARNING", _file_payload(2))
    time.sleep(1.2)
    assert dead.attempts <= 3  # a busy loop would have made thousands of attempts
    stop.set()
    assert writer._thread is not None
    writer._thread.join(timeout=6)
    assert not writer._thread.is_alive()  # stopping with a dead spool exits (BLK-AGENT-006 logged)
