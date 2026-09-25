"""E4 load generator (docs/12 E4): 10 file events per second in the audited folder, 1 process start every 5 s and 1
installer verification per minute (an approved installer dropped into the gatekeeper's folder).

Process starts run a copy of a harmless system executable from a sibling folder: an executable placed in the
gatekeeper's drop folder is staged (moved) by design, so it cannot be started from there (recorded in DEVIATIONS.md).
"""

from __future__ import annotations

import shutil
import subprocess
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

HARMLESS = Path(r"C:\Windows\System32\whoami.exe")


@dataclass
class LoadCounts:
    file_events: int = 0
    process_starts: int = 0
    installer_drops: int = 0
    errors: list[str] = field(default_factory=list)


class AgentLoad:
    def __init__(self, audited: Path, drop: Path, procs: Path, installer: Path) -> None:
        self.audited, self.drop, self.procs, self.installer = audited, drop, procs, installer
        self.counts = LoadCounts()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> AgentLoad:
        for d in (self.audited, self.drop, self.procs):
            d.mkdir(parents=True, exist_ok=True)
        self._exe = self.procs / "eval-proc.exe"
        shutil.copyfile(HARMLESS, self._exe)
        self._thread = threading.Thread(target=self._loop, name="agent-load", daemon=True)
        self._thread.start()
        return self

    def stop(self) -> LoadCounts:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=30)
        return self.counts

    def _loop(self) -> None:
        started = time.monotonic()
        tick = 0
        while not self._stop.is_set():
            target = started + tick * 0.1  # 10 file events per second
            self._file_event(tick)
            if tick % 50 == 0:  # every 5 s
                self._process_start()
            if tick % 600 == 0:  # every 60 s
                self._installer(tick)
            tick += 1
            delay = target + 0.1 - time.monotonic()
            if delay > 0:
                self._stop.wait(delay)

    def _file_event(self, tick: int) -> None:
        path = self.audited / f"load-{tick % 200:03d}.txt"  # create, then modify on later rounds
        try:
            with path.open("a", encoding="utf-8") as fh:
                fh.write(f"{tick}\n")
            self.counts.file_events += 1
        except OSError as exc:
            self.counts.errors.append(f"file: {exc}")

    def _process_start(self) -> None:
        try:
            subprocess.run([str(self._exe)], capture_output=True, timeout=10, check=False)
            self.counts.process_starts += 1
        except (OSError, subprocess.TimeoutExpired) as exc:
            self.counts.errors.append(f"process: {exc}")

    def _installer(self, tick: int) -> None:
        try:
            shutil.copyfile(self.installer, self.drop / f"setup-eval-{tick}.exe")
            self.counts.installer_drops += 1
        except OSError as exc:
            self.counts.errors.append(f"installer: {exc}")
