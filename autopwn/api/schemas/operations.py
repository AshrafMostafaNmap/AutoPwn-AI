"""Findings, defensive outcomes, approvals, alerts, reports, audit, purple IOCs, and WS event schemas."""
from __future__ import annotations

from typing import Annotated, Literal

from pydantic import Field

from .common import Band, FindingStatus, In, Out

DefensiveOutcomeKind = Literal["missed", "logged", "alerted", "detected", "responded", "prevented"]
EventKind = Literal[
    "plan.proposed",
    "plan.approved",
    "mode.changed",
    "task.updated",
    "tool_run.updated",
    "session.updated",
    "session.compacted",
    "message.delta",
    "question.asked",
    "scan.started",
    "scan.waiting",
    "scan.finished",
    "scanner.retry",
    "scope.refused",
    "stage.started",
    "stage.finished",
    "approvals.changed",
    "alerts.changed",
]


class Finding(Out):
    id: str
    lab_id: str
    owner_id: str
    source: Literal["pipeline", "agent"]
    title: str
    category: str
    address: str
    hostname: str
    port: int | None
    cve: list[str]
    cwe: str
    cvss: float
    band: Band
    risk_score: float
    status: FindingStatus
    created_at: float
    updated_at: float


class Observation(Out):
    """One sighting. `data` (what the target answered) is for staff."""
    scanner: str
    rule_id: str
    title: str
    url: str = ""
    severity: str = ""
    cvss: float | None = None
    cvss_vector: str = ""
    description: str = ""
    remediation: str = ""
    references: list[str] = []
    confidence: float = 0.0
    seen_at: float
    scan_id: str | None = None
    tool_run_id: str | None = None
    data: dict[str, object] | None = None


class FindingChange(Out):
    at: float
    actor: str
    from_status: FindingStatus
    to_status: FindingStatus
    reason: str
    scan_id: str | None


class Evidence(Out):
    kind: str
    sha256: str
    size: int
    summary: dict[str, object]
    created_at: float


class NewDefensiveOutcome(In):
    outcome: DefensiveOutcomeKind
    detection_latency_s: Annotated[float | None, Field(ge=0, le=86_400)] = None
    detection_rule: Annotated[str, Field(max_length=300)] = ""
    tuning_notes: Annotated[str, Field(max_length=2000)] = ""
    attack_techniques: Annotated[list[Annotated[str, Field(max_length=16)]], Field(max_length=20)] = []
    new_cycle: bool = False
    revises: Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")] | None = None


class DefensiveOutcomeOut(Out):
    sha256: str
    outcome: DefensiveOutcomeKind
    recorded_by: str
    recorded_at: float
    scan_id: str | None
    detection_latency_s: float | None
    detection_rule: str
    tuning_notes: str
    attack_techniques: list[str]
    cycle: int | None
    revision: int | None
    revises: str | None


class AssessmentComparisonOut(Out):
    first_outcome: DefensiveOutcomeKind
    latest_outcome: DefensiveOutcomeKind
    improved: bool
    latency_delta_s: float | None
    result: Literal["improved", "regressed", "mixed", "unchanged", "insufficient_data"]


class ResilienceDeltaOut(AssessmentComparisonOut):
    assessments: int
    previous_cycle: AssessmentComparisonOut


class FindingDetail(Finding):
    remediation_note: str
    accepted_until: float | None
    observations: list[Observation]
    history: list[FindingChange]
    evidence: list[Evidence]
    raw_allowed: bool
    defensive_outcomes: list[DefensiveOutcomeOut] = []
    resilience_delta: ResilienceDeltaOut | None = None


class StatusChange(In):
    status: Literal["false_positive", "risk_accepted"]
    reason: Annotated[str, Field(min_length=1, max_length=1000)]
    until: Annotated[float, Field(allow_inf_nan=False)] | None = None


class Reason(In):
    reason: Annotated[str, Field(max_length=1000)] = ""


class Remediation(In):
    note: Annotated[str, Field(max_length=4000)]


class Approval(Out):
    id: str
    lab_id: str
    scan_id: str | None
    tool_run_id: str | None
    finding_id: str | None
    finding: str
    technique: str
    target: str
    requested_by: str
    status: Literal["pending", "approved", "denied", "expired"]
    decided_by: str | None
    decided_at: float | None
    reason: str
    created_at: float


class Decision(In):
    approve: bool
    reason: Annotated[str, Field(max_length=500)] = ""


class Alert(Out):
    id: int
    kind: Literal["finding_high", "regression", "scan_failed", "schedule_skipped", "approval_requested"]
    severity: Band
    message: str
    created_at: float
    acked_by: str | None
    acked_at: float | None


class NewReport(In):
    kind: Literal["executive", "technical"]


class Report(Out):
    id: str
    kind: Literal["executive", "technical"]
    sha256: str
    created_by: str
    created_at: float


class AuditEntry(Out):
    seq: int
    ts: float
    actor: str
    actor_type: str
    lab_id: str | None
    ip: str
    action: str
    data: dict[str, object]
    hash: str


class Verified(Out):
    intact: bool
    broken_at: int | None
    entries: int


class IocEntryOut(Out):
    ts: float
    kind: Literal["finding", "http_flow", "tool_run"]
    target: str
    hostname: str
    port: int | None
    url: str
    indicator: str
    attack_techniques: list[str]
    scan_id: str | None
    tool_run_id: str | None
    finding_id: str | None
    evidence_sha256: str
    defensive_outcome: DefensiveOutcomeKind | None


class IocFeedOut(Out):
    lab_id: str
    items: list[IocEntryOut]


class EventMessageOut(Out):
    id: int
    lab_id: str
    kind: EventKind
    at: float
    data: dict[str, object] = {}


class WsControlOut(Out):
    kind: Literal["ready", "resync", "ping"]
