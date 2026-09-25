"""Models added in M6: investigations (API-FOR-01...05, 07, 08), findings, reports (API-FOR-09, API-RPT-01...03),
spool export (API-AGENT-04) and the explorer (API-EXP-01...04)."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import Field

from .common import ApiModel
from .schemas import Out
from .schemas_m5 import ForensicRunOut

ID = r"^[A-Za-z0-9._-]{1,31}$"
Severity = Literal["INFO", "WARNING", "HIGH", "CRITICAL"]


class InvestigationCreate(ApiModel):
    title: str = Field(min_length=1, max_length=200)
    description: str = Field(default="", max_length=5000)
    device_id: str = Field(pattern=ID)
    epoch: int | None = Field(default=None, ge=1)
    window_start: str
    window_end: str


class InvestigationPatch(ApiModel):  # scope fields (DRAFT only)
    title: str | None = Field(default=None, min_length=1, max_length=200)
    description: str | None = Field(default=None, max_length=5000)
    device_id: str | None = Field(default=None, pattern=ID)
    epoch: int | None = Field(default=None, ge=1)
    window_start: str | None = None
    window_end: str | None = None


class InvestigationVerifyBody(ApiModel):
    include_spool: bool = False


class FindingRef(ApiModel):
    type: Literal["event", "batch", "run", "alert"]
    id: str = Field(min_length=1, max_length=200)


class FindingCreate(ApiModel):
    severity: Severity
    title: str = Field(min_length=1, max_length=200)
    body: str = Field(min_length=1, max_length=10000)
    refs: list[FindingRef] = Field(default_factory=list, max_length=50)


class ConcludeBody(ApiModel):
    summary: str = Field(min_length=1, max_length=10000)


class InvestigationOut(Out):
    id: str
    case_number: str
    title: str
    description: str
    device_id: str
    epoch: int | None
    window_start: str
    window_end: str
    status: str
    created_by: str
    created_at: str
    started_at: str | None
    concluded_at: str | None
    conclusion_summary: str | None
    exported_at: str | None


class FindingOut(Out):
    id: str
    investigation_id: str
    created_by: str
    created_at: str
    severity: str
    title: str
    body: str
    refs: list[dict[str, Any]]


class ReportOut(Out):
    id: str
    investigation_id: str
    case_number: str
    version: int
    generated_by: str
    generated_at: str
    html_sha256: str
    json_sha256: str
    custody_seq: int
    file_names: dict[str, str]


class InvestigationDetailOut(Out):
    investigation: InvestigationOut
    runs: list[ForensicRunOut]
    findings: list[FindingOut]
    reports: list[ReportOut]
    custody_trail: list[dict[str, Any]] = Field(default_factory=list)


class SpoolItem(ApiModel):
    seq: int = Field(ge=1)
    event_hash: str = Field(pattern=r"^0x[0-9a-fA-F]{64}$")


class SpoolExport(ApiModel):  # API-AGENT-04
    epoch: int = Field(ge=1)
    items: list[SpoolItem]


class SpoolExportOut(Out):
    export_id: str
    first_seq: int
    last_seq: int
    count: int
