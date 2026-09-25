"""RegistryInventoryCollector (docs/06 sections 4 and 11, docs/16 section 3.4).

Polls every 60 s: HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall, HKLM\\SOFTWARE\\WOW6432Node\\...\\Uninstall and
HKCU\\...\\Uninstall. softwareKey = sha256 of the full registry path (hex, no 0x). A diff against the spool
`inventory` emits SOFTWARE_INSTALLED / SOFTWARE_REMOVED. The first snapshot after enrolment is the **baseline**:
every entry is recorded with baseline = true (INFO) and is ignored by ALR-12 and the CTI.
"""

from __future__ import annotations

import threading
from collections.abc import Callable
from dataclasses import dataclass

from blockos_core import canonical
from blockos_core.hashing import sha256

from ..spool import Spool
from . import ThreadedCollector

UNINSTALL = r"Software\Microsoft\Windows\CurrentVersion\Uninstall"
ROOTS = (("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
         ("HKLM", r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
         ("HKCU", UNINSTALL))  # fmt: skip
POLL_S = 60.0


@dataclass(frozen=True)
class Entry:
    registry_path: str
    display_name: str
    display_version: str | None
    publisher: str | None
    install_location: str | None

    @property
    def software_key(self) -> str:
        return sha256(self.registry_path.lower().encode("utf-8")).hex()


def read_uninstall_entries() -> dict[str, Entry]:
    """Live registry read (standard user). Entries without a DisplayName are not software for inventory purposes."""
    import winreg

    hives = {"HKLM": winreg.HKEY_LOCAL_MACHINE, "HKCU": winreg.HKEY_CURRENT_USER}
    out: dict[str, Entry] = {}
    for hive_name, sub in ROOTS:
        try:
            root = winreg.OpenKey(hives[hive_name], sub)
        except OSError:
            continue
        with root:
            for i in range(winreg.QueryInfoKey(root)[0]):
                name = winreg.EnumKey(root, i)
                try:
                    with winreg.OpenKey(root, name) as key:
                        values = {}
                        for field in ("DisplayName", "DisplayVersion", "Publisher", "InstallLocation"):
                            try:
                                values[field] = str(winreg.QueryValueEx(key, field)[0]).strip() or None
                            except OSError:
                                values[field] = None
                except OSError:
                    continue
                if not values["DisplayName"]:
                    continue
                entry = Entry(f"{hive_name}\\{sub}\\{name}", values["DisplayName"], values["DisplayVersion"],
                              values["Publisher"], values["InstallLocation"])  # fmt: skip
                out[entry.software_key] = entry
    return out


class RegistryInventoryCollector(ThreadedCollector):
    name = "registry"

    def __init__(self, spool: Spool, submit: Callable[..., bool],
                 reader: Callable[[], dict[str, Entry]] = read_uninstall_entries, poll_s: float = POLL_S) -> None:  # fmt: skip
        super().__init__()
        self.spool = spool
        self.submit = submit
        self.reader = reader
        self.poll_s = poll_s
        self._paths: dict[
            str, str
        ] = {}  # softwareKey -> registry path seen in a poll (the spool stores no path)

    def poll_once(self) -> tuple[int, int]:
        """Diff the registry against the spool inventory. Returns (installed, removed) counts."""
        current = self.reader()
        self._paths.update({k: e.registry_path for k, e in current.items()})
        baseline = self.spool.get("baseline_captured_at") is None
        now = canonical.now()
        with self.spool._lock:
            known = {r["software_key"]: dict(r) for r in self.spool.db.execute(
                "SELECT * FROM inventory WHERE removed_at IS NULL")}  # fmt: skip
        installed = removed = 0
        for key, e in current.items():
            if key in known:
                continue
            with self.spool.tx() as conn:
                conn.execute("INSERT INTO inventory (software_key, display_name, display_version, publisher_name,"
                             " install_location, first_seen_at, last_seen_at, removed_at, is_baseline) VALUES"
                             " (?, ?, ?, ?, ?, ?, ?, NULL, ?) ON CONFLICT(software_key) DO UPDATE SET removed_at = NULL,"
                             " last_seen_at = excluded.last_seen_at, display_version = excluded.display_version",
                             (key, e.display_name, e.display_version, e.publisher, e.install_location, now, now,
                              int(baseline)))  # fmt: skip
            self.submit("SOFTWARE_INSTALLED", "registry", "INFO" if baseline else "WARNING", {
                "softwareKey": key, "registryPath": e.registry_path, "displayName": e.display_name,
                "displayVersion": e.display_version, "publisher": e.publisher, "installLocation": e.install_location,
                "baseline": baseline,
            })  # fmt: skip
            installed += 1
        for key, row in known.items():
            if key in current:
                continue
            with self.spool.tx() as conn:
                conn.execute("UPDATE inventory SET removed_at = ? WHERE software_key = ?", (now, key))
            self.submit("SOFTWARE_REMOVED", "registry", "WARNING", {
                "softwareKey": key,
                "registryPath": self._paths.get(key, "(unknown: removed while the agent was not running)"),
                "displayName": row["display_name"], "displayVersion": row["display_version"],
            })  # fmt: skip
            removed += 1
        if baseline:
            self.spool.set(baseline_captured_at=now)
        return installed, removed

    def run(self, stop: threading.Event) -> None:
        self.poll_once()
        while not stop.wait(self.poll_s):
            self.poll_once()
