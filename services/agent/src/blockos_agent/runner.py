"""`blockos-agent run` (docs/06 sections 2, 3, 7.3): preflight, gatekeeper, outbox upload, lifecycle events.

M3 scope: the gatekeeper and the VERIFICATION outbox. Collectors, sealing/anchoring, EVENTS/BATCH upload and the
heartbeat arrive in M5 (F-M5-02 ... 07). An unreachable chain or backend never stops the agent (P6).
"""

from __future__ import annotations

import ctypes
import logging
import os
import threading
import time
import uuid
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from blockos_core import canonical
from blockos_core.errors import BlockOSError
from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer

from .api import AgentApi, BackendError, BackendUnreachable
from .audit_queue import AuditWriter
from .batching import Anchorer, Sealer
from .chain import AgentChain
from .config import AGENT_VERSION, AgentConfig
from .gatekeeper import Gatekeeper
from .heartbeat import Heartbeater, build_payload
from .identity import DeviceIdentity, load_identity
from .spool import Spool

log = logging.getLogger("blockos.agent")


def is_elevated() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except (AttributeError, OSError):
        return False


class _Handler(FileSystemEventHandler):
    def __init__(self, gatekeeper: Gatekeeper) -> None:
        self.gk = gatekeeper

    def on_any_event(self, event: FileSystemEvent) -> None:
        if event.is_directory or event.event_type not in ("created", "modified", "moved"):
            return
        target = getattr(event, "dest_path", "") or event.src_path
        self.gk.notice(Path(os.fsdecode(target)))


def preflight(cfg: AgentConfig, spool: Spool) -> tuple[DeviceIdentity, AgentChain]:
    """Refuse to start when not enrolled (BLK-AGENT-008), locked (009) or on the wrong chain (BLK-CHAIN-003)."""
    identity = load_identity(cfg)
    if not spool.enrolled:
        raise BlockOSError("BLK-AGENT-008", "device not enrolled; run `blockos-agent enroll`")
    if spool.get("agent_address") != identity.address or spool.get("device_id") != cfg.device_id:
        raise BlockOSError(
            "BLK-AGENT-002", "local state does not match the device key or id; re-enrol the device"
        )
    chain = AgentChain(cfg)
    try:
        chain.reader.check()
        device = chain.device(cfg.device_id)
    except BlockOSError as exc:
        if exc.code not in ("BLK-CHAIN-001", "BLK-CHAIN-002"):
            raise
        log.warning("chain unreachable at start; continuing fail-closed", extra={"code": exc.code})
        return identity, chain
    if device is None or not device.active or device.agent != identity.address:
        raise BlockOSError("BLK-AGENT-008", "device is not enrolled on chain with this key")
    if device.epoch != int(spool.get("epoch", "0") or 0):
        raise BlockOSError("BLK-AGENT-002", "spool epoch differs from the chain; re-enrol the device",
                           {"chainEpoch": device.epoch})  # fmt: skip
    return identity, chain


class Uploader:
    """Upload (docs/06 section 7.3): events first (seq order, <= 200 per request, straight from the spool), then the
    outbox (BATCH, VERIFICATION) in order. Backoff 2 s, 4 s, 8 s ... up to 5 min; nothing is ever lost locally."""

    MAX_EVENTS = 200

    def __init__(self, spool: Spool, api: AgentApi, max_backoff_s: float) -> None:
        self.spool = spool
        self.api = api
        self.max_backoff_s = max_backoff_s
        self.events_backoff_until = 0.0
        self.events_attempts = 0
        self.backend_reachable: bool | None = None

    def flush_events(self) -> int:
        if time.monotonic() < self.events_backoff_until:
            return 0
        with self.spool._lock:
            rows = self.spool.db.execute(
                "SELECT epoch, seq, canonical_json, event_hash, chain_hash FROM events WHERE uploaded_at IS NULL"
                " ORDER BY epoch, seq LIMIT ?", (self.MAX_EVENTS,)).fetchall()  # fmt: skip
        if not rows:
            return 0
        epoch = rows[0]["epoch"]
        chunk = [r for r in rows if r["epoch"] == epoch]
        body = {"deviceId": self.spool.get("device_id"), "epoch": epoch, "events": [
            {"seq": r["seq"], "canonicalJson": r["canonical_json"], "eventHash": r["event_hash"],
             "chainHash": r["chain_hash"]} for r in chunk]}  # fmt: skip
        cid = str(uuid.uuid4())  # one correlationId per upload batch (docs/25 section 5.2)
        try:
            self.api.request("POST", "/ingest/events", body, correlation_id=cid)
            log.info("events uploaded", extra={"correlationId": cid, "deviceId": body["deviceId"],
                                               "firstSeq": chunk[0]["seq"], "lastSeq": chunk[-1]["seq"]})  # fmt: skip
            self._mark_uploaded(epoch, chunk[-1]["seq"])
            self.events_attempts, self.backend_reachable = 0, True
            return len(chunk)
        except BackendError as exc:
            self.backend_reachable = True
            last = exc.details.get("lastIngestedSeq")
            if exc.code == "BLK-INGEST-002" and isinstance(last, int):
                self._mark_uploaded(epoch, last)  # the backend already holds <= last: resend from last + 1
                return 0
            log.warning(
                "event upload rejected", extra={"code": exc.code, "status": exc.status, "correlationId": cid}
            )
        except BackendUnreachable:
            self.backend_reachable = False
        self.events_attempts += 1
        self.events_backoff_until = time.monotonic() + min(2.0**self.events_attempts, self.max_backoff_s)
        return 0

    def _mark_uploaded(self, epoch: int, up_to_seq: int) -> None:
        with self.spool.tx() as conn:
            conn.execute("UPDATE events SET uploaded_at = ? WHERE epoch = ? AND seq <= ? AND uploaded_at IS NULL",
                         (canonical.now(), epoch, up_to_seq))  # fmt: skip

    def flush(self) -> int:
        sent = self.flush_events()
        for item in self.spool.due_outbox(canonical.now()):
            path = {"VERIFICATION": "/ingest/verification-results", "BATCH": "/ingest/batches"}.get(
                item["kind"]
            )
            payload = _loads(item["payload_json"])
            # the flow's correlationId: a verification result carries its own; an anchor attempt stores it in the
            # outbox payload under a reserved key that is not part of the API body
            cid = payload.pop("_correlationId", None) or payload.get("correlationId") or str(uuid.uuid4())
            try:
                if path:
                    self.api.request("POST", path, payload, correlation_id=cid)
                    log.info("uploaded", extra={"kind": item["kind"], "correlationId": cid})
                self.spool.outbox_sent(int(item["id"]))
                sent += 1
            except (BackendUnreachable, BackendError) as exc:
                attempts = int(item["attempts"]) + 1
                delay = min(2.0**attempts, self.max_backoff_s)
                later = canonical.format_timestamp(datetime.now(UTC) + timedelta(seconds=delay))
                self.spool.outbox_retry(int(item["id"]), attempts, later)
                if isinstance(exc, BackendError):
                    log.warning(
                        "upload rejected",
                        extra={"code": exc.code, "status": exc.status, "correlationId": cid},
                    )
                break  # keep upload order
        return sent


def _loads(text: str) -> Any:
    import json

    return json.loads(text)


class AgentRunner:
    def __init__(self, cfg: AgentConfig) -> None:
        self.cfg = cfg
        cfg.ensure_dirs()
        self.spool = Spool(cfg.spool_path)
        self.identity, self.chain = preflight(cfg, self.spool)
        self.gatekeeper = Gatekeeper(cfg, self.spool, self.chain.reader)
        self.uploader = Uploader(self.spool, AgentApi(cfg.api_url, cfg.device_id, self.identity.key),
                                 cfg.timings.upload_backoff_max_s)  # fmt: skip
        self.sealer = Sealer(self.spool)
        self.anchorer = Anchorer(self.spool, self.chain, self.identity.key, cfg.device_id)
        self._handled_seal_request = self.spool.get("seal_requested")
        self.stop_event = threading.Event()
        self.observer = Observer()
        self.writer = AuditWriter(self.spool)
        self.collectors = build_collectors(cfg, self.spool, self.writer.submit)
        self.heartbeater = Heartbeater(self.spool, self.uploader.api, self._heartbeat_payload)

    def collector_matrix(self) -> dict[str, str]:
        return {c.name: c.status for c in self.collectors}

    def _heartbeat_payload(self, stopping: bool = False) -> dict[str, Any]:
        counters = {"queueDepth": self.writer.depth, "outboxDepth": self.spool.outbox_depth(),
                    "overflowDropped": self.writer.overflow_dropped, "pendingAnchor": len(self.anchorer.pending())}  # fmt: skip
        try:
            self.chain.reader.block_number()
            reachable = True
        except BlockOSError:
            reachable = False
        return build_payload(self.spool, self.collector_matrix(), counters, reachable, stopping,
                             self.sealer.consecutive_failures)  # fmt: skip

    def start(self) -> None:
        self.cfg.lock_path.write_text(str(os.getpid()), encoding="utf-8")
        clean = self.spool.get("clean_shutdown", "1") == "1"
        self.spool.set(clean_shutdown="0")
        self.spool.append_event("AGENT_STARTED", "agent", "INFO", {
            "agentVersion": AGENT_VERSION, "collectors": self.collector_matrix(), "pid": os.getpid(),
            "elevated": is_elevated(), "previousShutdownClean": clean,
        })  # fmt: skip
        self.writer.start(self.stop_event)
        for collector in self.collectors:
            collector.start(self.stop_event)
        handler = _Handler(self.gatekeeper)
        for path in self.cfg.watch_paths:
            path.mkdir(parents=True, exist_ok=True)
            self.observer.schedule(handler, str(path), recursive=False)
        self.observer.start()
        log.info("agent started", extra={"deviceId": self.cfg.device_id})

    def run_once(self) -> None:
        self.gatekeeper.tick()
        requested = self.spool.get("seal_requested")
        if requested and requested != self._handled_seal_request:  # `blockos-agent seal-now` (operator)
            self._handled_seal_request = requested
            try:
                self.sealer.seal()
            except Exception:
                log.exception("seal-now failed", extra={"code": "BLK-AGENT-006"})
        self.sealer.tick()
        self.anchorer.tick()
        self.uploader.flush()
        self.heartbeater.tick()

    def run_forever(self) -> None:
        self.start()
        try:
            while not self.stop_event.is_set():
                self.run_once()
                self.stop_event.wait(self.cfg.timings.tick_s)
        except KeyboardInterrupt:
            pass
        finally:
            self.stop("OPERATOR")

    def stop(self, reason: str) -> None:
        self.stop_event.set()
        self.observer.stop()
        self.observer.join(timeout=5)
        self.writer.drain()  # every collected event is chained before AGENT_STOPPED
        self.heartbeater.payload = lambda: self._heartbeat_payload(stopping=True)
        self.heartbeater.tick(force=True)
        self.spool.append_event("AGENT_STOPPED", "agent", "WARNING",
                                {"reason": reason, "lastSeq": int(self.spool.get("last_seq", "0") or 0)})  # fmt: skip
        self.spool.set(clean_shutdown="1")
        try:  # docs/16 section 3.7: seal the open batch and try one anchor before exiting
            self.sealer.seal()
            self.anchorer.tick()
        except Exception:
            log.exception(
                "shutdown seal/anchor failed; the batch is anchored on the next start",
                extra={"code": "BLK-AGENT-006"},
            )
        try:
            self.uploader.flush()
        finally:
            self.cfg.lock_path.unlink(missing_ok=True)
            self.spool.close()


def build_collectors(cfg: AgentConfig, spool: Spool, submit: Callable[..., bool]) -> list[Any]:
    """The six collectors of docs/06 section 4 (minus any listed in collectors.disabled)."""
    from .collectors import DISABLED
    from .collectors.eventlog import SecurityLogCollector, SystemLogCollector
    from .collectors.files import WatchdogCollector
    from .collectors.registry import RegistryInventoryCollector
    from .collectors.wmi_sources import ProcessCollector, UsbCollector, scope_roots

    def get_state(key: str) -> str | None:
        return spool.get(key)

    def set_state(key: str, value: str) -> None:
        spool.set(**{key: value})

    collectors: list[Any] = [
        WatchdogCollector(cfg.file_watch_paths, submit, exclude=(cfg.staging_dir, cfg.quarantine_dir)),
        SecurityLogCollector(submit, get_state, set_state),
        SystemLogCollector(submit, get_state, set_state),
        UsbCollector(submit),
        ProcessCollector(spool, submit, scope_roots(cfg.staging_dir, cfg.quarantine_dir)),
        RegistryInventoryCollector(spool, submit),
    ]
    for c in collectors:
        if c.name in cfg.disabled_collectors:
            c.status = DISABLED
    return collectors


def running_pid(cfg: AgentConfig) -> int | None:
    try:
        pid = int(cfg.lock_path.read_text(encoding="utf-8").strip())
    except (OSError, ValueError):
        return None
    try:
        import psutil

        return pid if psutil.pid_exists(pid) else None
    except ImportError:  # pragma: no cover - psutil is an agent dependency
        return pid


def wait_seconds(seconds: float) -> None:
    time.sleep(seconds)
