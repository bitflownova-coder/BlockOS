"""Windows event-log collectors (docs/06 section 4, docs/16 sections 3.2-3.3).

SecurityLogCollector: 4624 USER_LOGON (logon types 2, 7, 10, 11; machine accounts `*$` excluded), 4672 ADMIN_LOGON,
4719 AUDIT_POLICY_CHANGED. Needs Administrator (or Event Log Readers) -> otherwise DISABLED_NO_PRIVILEGE.
SystemLogCollector: 7045 SERVICE_INSTALLED (readable by standard users).

Records are pulled forward from a persisted bookmark (the last record number, agent_state) so a restart neither
repeats nor skips events. The parsers are pure functions over the record's insertion strings, tested with recorded
fixtures; the live tier needs the real log (docs/19 section 1).
"""

from __future__ import annotations

import logging
import threading
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

from blockos_core import canonical

from . import DISABLED_NO_PRIVILEGE, ENABLED, FAILED, ThreadedCollector

log = logging.getLogger("blockos.agent.eventlog")
KEPT_LOGON_TYPES = {2, 7, 10, 11}
ERROR_PRIVILEGE_NOT_HELD, ERROR_ACCESS_DENIED = 1314, 5
Parsed = tuple[str, str, dict[str, Any]]  # (eventType, severity, payload)


def _s(values: list[str], i: int) -> str:
    return values[i] if i < len(values) and values[i] is not None else ""


def _opt(values: list[str], i: int) -> str | None:
    value = _s(values, i).strip()
    return None if value in ("", "-") else value


def parse_security(event_id: int, record_id: int, values: list[str]) -> Parsed | None:
    """Map a Security-log record (insertion strings per the Windows schema) to a BlockOS event, or None if filtered."""
    if event_id == 4624:  # 5 TargetUserName, 6 TargetDomainName, 7 TargetLogonId, 8 LogonType, 18 IpAddress
        user, logon_type = _s(values, 5), int(_s(values, 8) or 0)
        if logon_type not in KEPT_LOGON_TYPES or user.endswith("$"):
            return None
        return ("USER_LOGON", "INFO", {
            "windowsEventId": 4624, "recordId": record_id, "targetUser": user, "targetDomain": _s(values, 6),
            "logonType": logon_type, "sourceIp": _opt(values, 18), "logonId": _s(values, 7),
        })  # fmt: skip
    if event_id == 4672:  # 1 SubjectUserName, 2 SubjectDomainName, 3 SubjectLogonId, 4 PrivilegeList
        user = _s(values, 1)
        if user.endswith("$"):
            return None
        privileges = sorted(p.strip() for p in _s(values, 4).split() if p.strip())
        return ("ADMIN_LOGON", "HIGH", {
            "windowsEventId": 4672, "recordId": record_id, "subjectUser": user, "subjectDomain": _s(values, 2),
            "logonId": _s(values, 3), "privileges": privileges,
        })  # fmt: skip
    if event_id == 4719:  # 1 SubjectUserName, 4 CategoryId, 6 SubcategoryGuid, 7 AuditPolicyChanges
        return ("AUDIT_POLICY_CHANGED", "CRITICAL", {
            "windowsEventId": 4719, "recordId": record_id, "subjectUser": _s(values, 1), "categoryId": _s(values, 4),
            "subcategoryGuid": _s(values, 6), "auditPolicyChanges": _s(values, 7),
        })  # fmt: skip
    return None


def normalise_image_path(raw: str) -> str:
    """Unquote and strip arguments where possible; the raw value is kept separately (imagePathRaw)."""
    value = raw.strip()
    if value.startswith('"') and '"' in value[1:]:
        return value[1 : value.index('"', 1)]
    lower = value.lower()
    for ext in (".exe", ".sys", ".dll"):
        if ext + " " in lower:
            return value[: lower.index(ext + " ") + len(ext)]
    return value


def parse_system(event_id: int, record_id: int, values: list[str]) -> Parsed | None:
    """7045 from Service Control Manager: 0 ServiceName, 1 ImagePath, 2 ServiceType, 3 StartType, 4 AccountName."""
    if event_id != 7045:
        return None
    raw = _s(values, 1)
    return ("SERVICE_INSTALLED", "HIGH", {
        "windowsEventId": 7045, "recordId": record_id, "serviceName": _s(values, 0),
        "imagePath": normalise_image_path(raw), "imagePathRaw": raw, "serviceType": _s(values, 2),
        "startType": _s(values, 3), "accountName": _opt(values, 4),
    })  # fmt: skip


class EventLogCollector(ThreadedCollector):
    channel = "System"
    source = "system_log"
    event_ids: tuple[int, ...] = ()

    def __init__(self, submit: Callable[..., bool], get_state: Callable[[str], str | None],
                 set_state: Callable[[str, str], None], poll_s: float = 2.0) -> None:  # fmt: skip
        super().__init__()
        self.submit = submit
        self.get_state = get_state
        self.set_state = set_state
        self.poll_s = poll_s
        self._handle: Any = None
        self.status = self.probe()

    def parse(self, event_id: int, record_id: int, values: list[str]) -> Parsed | None:  # pragma: no cover
        raise NotImplementedError

    def probe(self) -> str:
        """Open the channel now so the collector matrix is accurate from the first heartbeat (TEST-AGENT-026)."""
        try:
            import win32evtlog

            self._handle = win32evtlog.OpenEventLog(None, self.channel)
            return ENABLED
        except ImportError:
            return DISABLED_NO_PRIVILEGE
        except Exception as exc:
            if getattr(exc, "winerror", None) in (ERROR_PRIVILEGE_NOT_HELD, ERROR_ACCESS_DENIED) or (
                exc.args and exc.args[0] in (ERROR_PRIVILEGE_NOT_HELD, ERROR_ACCESS_DENIED)
            ):
                log.warning(
                    "collector disabled: no privilege",
                    extra={"code": "BLK-AGENT-004", "collector": self.name},
                )
                return DISABLED_NO_PRIVILEGE
            log.exception("collector failed to open %s", self.channel, extra={"code": "BLK-AGENT-005"})
            return FAILED

    @property
    def bookmark_key(self) -> str:
        return f"bookmark_{self.name}"

    def poll_once(self) -> int:
        """Read records newer than the bookmark (forwards). The first run starts at the current end of the log."""
        import win32evtlog

        total = win32evtlog.GetNumberOfEventLogRecords(self._handle)
        oldest = win32evtlog.GetOldestEventLogRecord(self._handle)
        newest = oldest + total - 1
        bookmark = self.get_state(self.bookmark_key)
        if bookmark is None:  # never replay history from before enrolment
            self.set_state(self.bookmark_key, str(newest))
            return 0
        start = int(bookmark) + 1
        if start > newest:
            return 0
        flags = win32evtlog.EVENTLOG_SEEK_READ | win32evtlog.EVENTLOG_FORWARDS_READ
        emitted, last = 0, int(bookmark)
        records = win32evtlog.ReadEventLog(self._handle, flags, max(start, oldest))
        while records:
            for rec in records:
                last = max(last, int(rec.RecordNumber))
                event_id = int(rec.EventID) & 0xFFFF
                if event_id in self.event_ids:
                    parsed = self.parse(event_id, int(rec.RecordNumber), list(rec.StringInserts or []))
                    if parsed:
                        occurred = canonical.format_timestamp(
                            datetime.fromtimestamp(rec.TimeGenerated.timestamp(), tz=UTC))  # fmt: skip
                        self.submit(parsed[0], self.source, parsed[1], parsed[2], occurred)
                        emitted += 1
            records = win32evtlog.ReadEventLog(self._handle, win32evtlog.EVENTLOG_SEQUENTIAL_READ
                                               | win32evtlog.EVENTLOG_FORWARDS_READ, 0)  # fmt: skip
        self.set_state(self.bookmark_key, str(last))
        return emitted

    def run(self, stop: threading.Event) -> None:
        while not stop.wait(self.poll_s):
            self.poll_once()


class SecurityLogCollector(EventLogCollector):
    name = "security_log"
    channel = "Security"
    source = "security_log"
    event_ids = (4624, 4672, 4719)

    def parse(self, event_id: int, record_id: int, values: list[str]) -> Parsed | None:
        return parse_security(event_id, record_id, values)


class SystemLogCollector(EventLogCollector):
    name = "system_log"
    channel = "System"
    source = "system_log"
    event_ids = (7045,)

    def parse(self, event_id: int, record_id: int, values: list[str]) -> Parsed | None:
        return parse_system(event_id, record_id, values)
