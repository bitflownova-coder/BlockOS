"""WatchdogCollector (docs/06 section 4, docs/16 section 3.1): FILE_CREATED / FILE_MODIFIED / FILE_DELETED.

Paths are absolute, normalised with os.path.normpath, drive letter upper-case. Events are debounced over 500 ms
per path: consecutive modifications within the window collapse into one. sha256 is null for directories and for
files over 50 MB. Unreadable watch paths leave the collector DEGRADED (reduced coverage), not stopped.
"""

from __future__ import annotations

import os
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from blockos_core import canonical
from blockos_core.hashing import sha256_file
from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer

from . import DEGRADED, ENABLED, ThreadedCollector

MAX_HASH_BYTES = 50 * 1024 * 1024
DEBOUNCE_S = 0.5
POLL_S = 0.1  # emission latency is at most DEBOUNCE_S + POLL_S


def normalise_path(path: str) -> str:
    p = os.path.normpath(os.path.abspath(path))
    return p[0].upper() + p[1:] if len(p) > 1 and p[1] == ":" else p


def _file_facts(path: str) -> tuple[bool, int | None, str | None]:
    try:
        if os.path.isdir(path):
            return True, None, None
        size = os.path.getsize(path)
        digest = sha256_file(Path(path)) if size <= MAX_HASH_BYTES else None
        return False, size, digest
    except OSError:
        return False, None, None


class WatchdogCollector(ThreadedCollector, FileSystemEventHandler):
    name = "watchdog"

    def __init__(self, paths: list[Path], submit: Callable[..., bool], debounce_s: float = DEBOUNCE_S,
                 exclude: tuple[Path, ...] = (), clock: Callable[[], float] = time.monotonic) -> None:  # fmt: skip
        ThreadedCollector.__init__(self)
        self.paths = paths
        self.submit = submit
        self.debounce_s = debounce_s
        self.exclude = tuple(str(e.resolve()).lower() for e in exclude)
        self.clock = clock
        self._pending: dict[str, tuple[str, float, str]] = {}  # path -> (kind, last change, occurredAt)
        self._lock = threading.Lock()
        self.observer = Observer()

    # -- watchdog callbacks -----------------------------------------------------------------------------------
    def on_any_event(self, event: FileSystemEvent) -> None:
        kinds = {"created": "FILE_CREATED", "modified": "FILE_MODIFIED", "deleted": "FILE_DELETED"}
        if event.event_type == "moved":
            self.record("FILE_DELETED", os.fsdecode(event.src_path))
            self.record("FILE_CREATED", os.fsdecode(getattr(event, "dest_path", "")))
        elif event.event_type in kinds and not (event.is_directory and event.event_type == "modified"):
            self.record(kinds[event.event_type], os.fsdecode(event.src_path))

    def record(self, kind: str, raw_path: str) -> None:
        path = normalise_path(raw_path)
        if path.lower().startswith(self.exclude) and self.exclude:
            return
        with self._lock:
            previous = self._pending.get(path)
            if previous and self.clock() - previous[1] >= self.debounce_s:
                # the window already closed (the flush poll has not run yet): emit it, never merge across windows
                del self._pending[path]
                expired: tuple[str, str, str] | None = (path, previous[0], previous[2])
                previous = None
            else:
                expired = None
            if previous and previous[0] == "FILE_CREATED" and kind == "FILE_MODIFIED":
                kind = "FILE_CREATED"  # a create followed by writes is one creation
            first_seen = previous[2] if previous and kind != "FILE_DELETED" else canonical.now()
            self._pending[path] = (kind, self.clock(), first_seen)
        if expired is not None:
            self._emit(*expired)

    def flush(self, force: bool = False) -> int:
        """Emit events whose path has been quiet for the debounce window."""
        now = self.clock()
        with self._lock:
            ready = [(p, v) for p, v in self._pending.items() if force or now - v[1] >= self.debounce_s]
            for p, _ in ready:
                del self._pending[p]
        for path, (kind, _changed, occurred) in ready:
            self._emit(path, kind, occurred)
        return len(ready)

    def _emit(self, path: str, kind: str, occurred: str) -> None:
        self.submit(kind, "watchdog", "WARNING" if kind == "FILE_DELETED" else "INFO", self._payload(kind, path),
                    occurred)  # fmt: skip

    @staticmethod
    def _payload(kind: str, path: str) -> dict[str, Any]:
        if kind == "FILE_DELETED":
            return {"path": path, "isDirectory": False}
        is_dir, size, digest = _file_facts(path)
        if kind == "FILE_CREATED":
            return {"path": path, "isDirectory": is_dir, "sizeBytes": size, "sha256": digest}
        return {"path": path, "sizeBytes": size, "sha256": digest}

    def run(self, stop: threading.Event) -> None:
        watched = 0
        for path in self.paths:
            if path.is_dir() and os.access(path, os.R_OK):
                self.observer.schedule(self, str(path), recursive=True)
                watched += 1
        self.status = ENABLED if watched == len(self.paths) and watched else DEGRADED
        self.observer.start()
        try:
            while not stop.wait(POLL_S):
                self.flush()
        finally:
            self.flush(force=True)
            self.observer.stop()
            self.observer.join(timeout=5)
