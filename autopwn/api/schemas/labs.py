"""Lab, membership, access request, asset, overview, and per-lab budget schemas."""
from __future__ import annotations

from typing import Annotated, Literal

from pydantic import Field, field_validator

from .auth import Account, NewStudent
from .common import Band, Criticality, In, Out, Rate, Role, Text

Exposure = Literal["isolated", "internal", "internet"]
AutonomyMode = Literal["supervised", "cyber_range_auto"]
StudentSlicePolicy = Literal["isolated", "lab_scope"]
Hosts = Annotated[dict[str, str], Field(max_length=1000, description="name: address")]
RequestFilterStatus = Literal["pending", "approved", "rejected", ""]


class ScopeRules(In):
    """Both lists are always sent: leaving one out must never clear it."""
    in_scope: Annotated[list[Text], Field(max_length=256)]
    out_of_scope: Annotated[list[Text], Field(max_length=256)]


class Engagement(In):
    allowed: list[Literal["discovery", "port_scan", "vuln_scan", "web", "validation"]]
    rate: Rate
    notes: Annotated[str, Field(max_length=4000)] = ""
    autonomy_mode: AutonomyMode = "supervised"
    auto_approve_intrusive: bool = False
    student_slice_policy: StudentSlicePolicy = "isolated"


NO_SCOPE = ScopeRules(in_scope=[], out_of_scope=[])
DEFAULT_RULES = Engagement(allowed=["discovery", "port_scan", "vuln_scan", "web", "validation"], rate="balanced")


class Window(In):
    days: Annotated[list[Annotated[int, Field(ge=0, le=6)]], Field(min_length=1, max_length=7)]
    start: Annotated[str, Field(max_length=5)]
    end: Annotated[str, Field(max_length=5)]
    tz: Annotated[str, Field(max_length=64)] = "UTC"


class Authorization(In):
    authorized_by: Annotated[str, Field(max_length=200)]
    ref: Annotated[str, Field(max_length=300)]
    doc_sha256: Annotated[str, Field(max_length=64)] = ""
    authorized_at: Annotated[float | None, Field(allow_inf_nan=False)] = None


class ScopeOut(Out):
    in_scope: list[str]
    out_of_scope: list[str]


class EngagementOut(Out):
    allowed: list[Literal["discovery", "port_scan", "vuln_scan", "web", "validation"]]
    rate: Rate
    notes: str = ""
    autonomy_mode: AutonomyMode = "supervised"
    auto_approve_intrusive: bool = False
    student_slice_policy: StudentSlicePolicy = "isolated"


class WindowOut(Out):
    days: list[int]
    start: str
    end: str
    tz: str = "UTC"


class AuthorizationOut(Out):
    authorized_by: str
    ref: str
    doc_sha256: str = ""
    authorized_at: float | None = None


class NewLab(In):
    name: Annotated[str, Field(max_length=120)]
    scope: ScopeRules
    roe: Engagement = DEFAULT_RULES
    exposure: Exposure | None = None
    window: Window | None = None
    hosts: Hosts = {}
    authorization: Authorization | None = None


class LabChange(In):
    """Only what is sent changes."""
    name: Annotated[str | None, Field(max_length=120)] = None
    scope: ScopeRules | None = None
    roe: Engagement | None = None
    exposure: Exposure | None = None
    window: Window | None = None
    hosts: Hosts | None = None
    locked: bool | None = None

    @field_validator("name", "scope", "roe", "hosts", "locked", mode="before")
    @classmethod
    def _reject_explicit_null(cls, value: object) -> object:
        if value is None:
            raise ValueError("cannot be null")
        return value


class Permissions(Out):
    discovery: bool
    port_scan: bool
    vuln_scan: bool
    web: bool
    validation: Literal["off", "approval", "allowed"]
    report_export: bool
    ai: bool
    token_budget: int


class PermissionsChange(In):
    discovery: bool | None = None
    port_scan: bool | None = None
    vuln_scan: bool | None = None
    web: bool | None = None
    validation: Literal["off", "approval", "allowed"] | None = None
    report_export: bool | None = None
    ai: bool | None = None
    token_budget: Annotated[int, Field(ge=0)] | None = None

    @field_validator(
        "discovery", "port_scan", "vuln_scan", "web", "validation", "report_export", "ai", "token_budget",
        mode="before",
    )
    @classmethod
    def _reject_explicit_null(cls, value: object) -> object:
        if value is None:
            raise ValueError("cannot be null")
        return value


class Lab(Out):
    id: str
    name: str
    locked: bool
    authorized: bool
    role: Annotated[Role, Field(description="what you are in this lab")]


class LabDetail(Lab):
    scope: ScopeOut
    roe: EngagementOut
    exposure: Exposure | None
    window: WindowOut | None
    hosts: dict[str, str]
    authorization: AuthorizationOut | None
    permissions: Annotated[Permissions | None, Field(description="yours, when you are a student here")]
    slice: list[str] | None


class NewMember(In):
    """An existing account, or `student` to make a new one."""
    username: Annotated[str, Field(max_length=64)] = ""
    student: NewStudent | None = None
    access: Literal["student", "supervisor", "viewer"] = "student"
    permissions: PermissionsChange | None = None
    slice: Annotated[list[Text] | None, Field(max_length=256)] = None


class Member(Out):
    user: Account
    access: Literal["owner", "supervisor", "viewer", "student"]
    permissions: Permissions
    slice: list[str]
    scans: int
    findings: int


class AddedMember(Member):
    password: Annotated[str, Field(description="only for a new account: shown once")] = ""


class SliceChange(In):
    slice: Annotated[list[Text], Field(max_length=256)]
    expected_slice: Annotated[list[Text] | None, Field(max_length=256)] = None


class SliceBatchPreviewIn(In):
    csv: Annotated[str, Field(min_length=1, max_length=1_000_000)]


class SliceBatchApplyIn(In):
    csv: Annotated[str, Field(min_length=1, max_length=1_000_000)]
    snapshot_hash: Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]


class SliceBatchRowOut(Out):
    row_number: int
    username: str
    user_id: str | None
    current_slice: list[str]
    next_slice: list[str]
    action: Literal["update", "clear", "unchanged", "error"]
    errors: list[str]
    warning: str = ""


class SliceBatchSummaryOut(Out):
    total: int
    valid: int
    changed: int
    unchanged: int
    cleared: int
    errors: int


class SliceBatchPreviewOut(Out):
    valid: bool
    snapshot_hash: str
    rows: list[SliceBatchRowOut]
    summary: SliceBatchSummaryOut


class SliceBatchApplyOut(Out):
    updated: int
    cleared: int
    unchanged: int
    snapshot_hash: str


class CatalogLab(Out):
    """A lab as a student discovering it sees it: name and supervisor only, never its rules."""
    lab_id: str
    name: str
    supervisor: str
    status: Literal["none", "pending", "approved", "rejected", "member"]


class JoinRequest(Out):
    lab_id: str
    lab_name: str
    user: str
    username: str
    status: Literal["pending", "approved", "rejected"]
    note: str
    requested_at: float
    decided_by: str
    decided_at: float | None


class JoinRequestIn(In):
    note: Annotated[str, Field(max_length=280)] = ""


class Service(Out):
    port: int
    protocol: str
    name: str
    product: str
    version: str


class Asset(Out):
    id: str
    address: str
    hostname: str
    criticality: Criticality | None
    last_seen_at: float
    services: list[Service]
    findings: int


class CriticalityChange(In):
    criticality: Criticality | None


class TrendPoint(Out):
    scan_id: str
    at: float
    bands: dict[Band, int]


class Overview(Out):
    open: dict[Band, int]
    risk: float
    validated: int
    trend: list[TrendPoint]
    approvals: int
    alerts: int
    expiring: int


class LabBudgetIn(In):
    lab_budget: Annotated[int, Field(ge=0)]


class LabBudgetOut(Out):
    user_limit: int
    user_used: int
    user_left: int | None
    lab_limit: int | None = None
    lab_used: int | None = None
    lab_left: int | None = None
