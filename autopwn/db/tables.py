"""The 30 tables of docs/architecture/02-data.md section 2.

Times are UTC epoch seconds. Ids that appear in URLs are random hex; ids of append-only rows
count up. State changes are never made here: services and the sink do that.
"""
from __future__ import annotations

import time
import uuid
from typing import Any

from sqlalchemy import (
    JSON,
    BigInteger,
    CheckConstraint,
    Float,
    ForeignKey,
    Index,
    Integer,
    MetaData,
    String,
    Text,
    UniqueConstraint,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

from ..domain import Band, Criticality, Exposure, FindingStatus, RunStatus
from ..domain.agent_plan import Mode

ROLES = ("admin", "supervisor", "viewer", "student")
ACCESS = ("owner", "supervisor", "viewer", "student")
OVERRIDE_EFFECTS = ("allow", "deny")
TOOL_RUN_KLASS = ("read", "session", "touch", "intrusive")
REQUEST_STATUS = ("pending", "approved", "rejected")
SESSION_STATUS = ("idle", "running", "waiting_user", "awaiting_approval", "paused", "error")
TOOL_RUN_STATUS = ("queued", "awaiting_approval", "running", "completed", "failed", "denied", "cancelled")
APPROVAL_STATUS = ("pending", "approved", "denied", "expired")
ALERT_KINDS = ("finding_high", "regression", "scan_failed", "schedule_skipped", "approval_requested")

Json = JSON().with_variant(JSONB(), "postgresql")
JsonOrNull = JSON(none_as_null=True).with_variant(JSONB(none_as_null=True), "postgresql")
Counter = BigInteger().with_variant(Integer, "sqlite")      # SQLite only counts up INTEGER keys


def new_id() -> str:
    return uuid.uuid4().hex


class Base(DeclarativeBase):
    metadata = MetaData(naming_convention={
        "ix": "ix_%(table_name)s_%(column_0_N_name)s", "uq": "uq_%(table_name)s_%(column_0_N_name)s",
        "ck": "ck_%(table_name)s_%(constraint_name)s", "fk": "fk_%(table_name)s_%(column_0_name)s",
        "pk": "pk_%(table_name)s"})
    type_annotation_map = {str: Text, float: Float(53), dict[str, Any]: Json, list[Any]: Json}


def one_of(column: str, values) -> CheckConstraint:
    allowed = ", ".join(f"'{v}'" for v in values)
    return CheckConstraint(f"{column} IN ({allowed})", name=column)


def _id() -> Mapped[str]:
    return mapped_column(String(32), primary_key=True, default=new_id)


def _seq() -> Mapped[int]:
    return mapped_column(Counter, primary_key=True, autoincrement=True)


def _ref(target: str, *, null: bool = False, ondelete: str = "CASCADE") -> Mapped[Any]:
    return mapped_column(String(32), ForeignKey(target, ondelete="SET NULL" if null else ondelete), nullable=null)


def _now() -> Mapped[float]:
    return mapped_column(default=time.time)


# ── identity and access ───────────────────────────────────────────────────

class User(Base):
    __tablename__ = "users"
    __table_args__ = (one_of("role", ROLES),)
    id: Mapped[str] = _id()
    username: Mapped[str] = mapped_column(String(64), unique=True)
    role: Mapped[str] = mapped_column(String(16))
    display_name: Mapped[str] = mapped_column(default="")
    password_hash: Mapped[str]
    must_change: Mapped[bool] = mapped_column(default=False)
    active: Mapped[bool] = mapped_column(default=True)
    email: Mapped[str] = mapped_column(default="")
    student_number: Mapped[str] = mapped_column(default="")
    group_name: Mapped[str] = mapped_column(default="")
    created_at: Mapped[float] = _now()


class LoginSession(Base):
    __tablename__ = "sessions"
    id: Mapped[str] = _id()
    user_id: Mapped[str] = _ref("users.id")
    refresh_hash: Mapped[str] = mapped_column(String(64), unique=True)
    ip: Mapped[str] = mapped_column(default="")
    user_agent: Mapped[str] = mapped_column(default="")
    created_at: Mapped[float] = _now()
    last_seen_at: Mapped[float] = _now()
    revoked_at: Mapped[float | None]
    __table_args__ = (Index(None, "user_id"),)


class Lockout(Base):
    """Keyed by username alone, so spreading attempts over labs does not help (A6)."""
    __tablename__ = "lockouts"
    username: Mapped[str] = mapped_column(String(64), primary_key=True)
    failures: Mapped[int] = mapped_column(default=0)
    locked_until: Mapped[float | None]


class ApiToken(Base):
    __tablename__ = "api_tokens"
    id: Mapped[str] = _id()
    user_id: Mapped[str] = _ref("users.id")
    name: Mapped[str]
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    scopes: Mapped[list[Any]] = mapped_column(default=list)
    created_at: Mapped[float] = _now()
    last_used_at: Mapped[float | None]
    revoked_at: Mapped[float | None]
    __table_args__ = (Index(None, "user_id"),)


class UserPermissionOverride(Base):
    """Per-user capability override (allow/deny), optionally expiring (G93)."""
    __tablename__ = "user_permission_overrides"
    user_id: Mapped[str] = mapped_column(String(32), ForeignKey("users.id", ondelete="CASCADE"), primary_key=True)
    action: Mapped[str] = mapped_column(String(48), primary_key=True)
    effect: Mapped[str] = mapped_column(String(5))
    reason: Mapped[str] = mapped_column(String(280), default="", server_default=text("''"))
    granted_by: Mapped[str | None] = _ref("users.id", null=True)
    granted_at: Mapped[float]
    expires_at: Mapped[float | None]
    __table_args__ = (
        one_of("effect", OVERRIDE_EFFECTS),
        Index(None, "action"),
        Index(
            "ix_user_permission_overrides_expires_at",
            "expires_at",
            postgresql_where=text("expires_at IS NOT NULL"),
            sqlite_where=text("expires_at IS NOT NULL"),
        ),
    )


# ── labs ──────────────────────────────────────────────────────────────────

class Lab(Base):
    __tablename__ = "labs"
    id: Mapped[str] = _id()
    name: Mapped[str] = mapped_column(String(120), unique=True)
    owner_id: Mapped[str] = _ref("users.id", ondelete="RESTRICT")
    scope: Mapped[dict[str, Any]] = mapped_column(default=dict)             # {in_scope, out_of_scope}
    roe: Mapped[dict[str, Any]] = mapped_column(default=dict)
    exposure: Mapped[str | None] = mapped_column(String(16))
    window: Mapped[dict[str, Any] | None] = mapped_column(JsonOrNull)
    hosts: Mapped[dict[str, Any]] = mapped_column(default=dict)             # {name: ip}
    authorization: Mapped[dict[str, Any] | None] = mapped_column(JsonOrNull)      # no scan without it (S15)
    locked: Mapped[bool] = mapped_column(default=False)
    created_at: Mapped[float] = _now()
    __table_args__ = (CheckConstraint(f"exposure IS NULL OR exposure IN ({', '.join(repr(e.value) for e in Exposure)})", name="exposure"),)


class LabAccess(Base):
    __tablename__ = "lab_access"
    lab_id: Mapped[str] = mapped_column(String(32), ForeignKey("labs.id", ondelete="CASCADE"), primary_key=True)
    user_id: Mapped[str] = mapped_column(String(32), ForeignKey("users.id", ondelete="CASCADE"), primary_key=True)
    access: Mapped[str] = mapped_column(String(16))
    permissions: Mapped[dict[str, Any]] = mapped_column(default=dict)
    slice: Mapped[list[Any]] = mapped_column(default=list)
    added_by: Mapped[str] = mapped_column(default="")
    added_at: Mapped[float] = _now()
    __table_args__ = (one_of("access", ACCESS), Index(None, "user_id"))


class LabRequest(Base):
    """A student's request to join a lab. An admin approves (creates a LabAccess) or rejects it.
    A LabAccess row still means membership; a request never grants any access by itself."""
    __tablename__ = "lab_requests"
    lab_id: Mapped[str] = mapped_column(String(32), ForeignKey("labs.id", ondelete="CASCADE"), primary_key=True)
    user_id: Mapped[str] = mapped_column(String(32), ForeignKey("users.id", ondelete="CASCADE"), primary_key=True)
    status: Mapped[str] = mapped_column(String(10))
    note: Mapped[str] = mapped_column(String(280), default="")
    requested_at: Mapped[float] = _now()
    decided_by: Mapped[str] = mapped_column(default="")
    decided_at: Mapped[float | None] = mapped_column(default=None)
    __table_args__ = (one_of("status", REQUEST_STATUS), Index(None, "user_id"))


# ── assets ────────────────────────────────────────────────────────────────

class AssetRow(Base):
    __tablename__ = "assets"
    id: Mapped[str] = _id()
    lab_id: Mapped[str] = _ref("labs.id")
    address: Mapped[str] = mapped_column(String(64))
    hostname: Mapped[str] = mapped_column(default="")
    criticality: Mapped[str | None] = mapped_column(String(16))
    first_seen_scan: Mapped[str | None] = _ref("scans.id", null=True)
    last_seen_scan: Mapped[str | None] = _ref("scans.id", null=True)
    last_seen_at: Mapped[float] = _now()
    __table_args__ = (UniqueConstraint("lab_id", "address"),
                      CheckConstraint(f"criticality IS NULL OR criticality IN ({', '.join(repr(c.value) for c in Criticality)})",
                                      name="criticality"))


class ServiceRow(Base):
    __tablename__ = "services"
    id: Mapped[str] = _id()
    asset_id: Mapped[str] = _ref("assets.id")
    port: Mapped[int]
    protocol: Mapped[str] = mapped_column(String(8), default="tcp")
    name: Mapped[str] = mapped_column(default="")
    product: Mapped[str] = mapped_column(default="")
    version: Mapped[str] = mapped_column(default="")
    banner: Mapped[str] = mapped_column(default="")
    first_seen_scan: Mapped[str | None] = _ref("scans.id", null=True)
    last_seen_scan: Mapped[str | None] = _ref("scans.id", null=True)
    last_seen_at: Mapped[float] = _now()
    __table_args__ = (UniqueConstraint("asset_id", "port", "protocol"),)


# ── scans ─────────────────────────────────────────────────────────────────

_SCAN_STATUS = [s.value for s in RunStatus if s is not RunStatus.SKIPPED]


class ScanRow(Base):
    __tablename__ = "scans"
    id: Mapped[str] = _id()
    lab_id: Mapped[str] = _ref("labs.id")
    requested_by: Mapped[str] = _ref("users.id", ondelete="RESTRICT")
    schedule_id: Mapped[str | None] = _ref("scan_schedules.id", null=True)
    status: Mapped[str] = mapped_column(String(20), default=RunStatus.QUEUED.value)
    targets_requested: Mapped[list[Any]] = mapped_column(default=list)
    targets_resolved: Mapped[dict[str, Any]] = mapped_column(default=dict)  # {requested: [addresses]}, resolved once (R1)
    techniques: Mapped[list[Any]] = mapped_column(default=list)
    rate_profile: Mapped[str] = mapped_column(String(16), default="balanced")
    cancel_requested: Mapped[bool] = mapped_column(default=False)
    error: Mapped[str] = mapped_column(default="")
    created_at: Mapped[float] = _now()
    started_at: Mapped[float | None]
    finished_at: Mapped[float | None]
    __table_args__ = (
        one_of("status", _SCAN_STATUS),
        Index("ix_scans_lab_recent", "lab_id", text("created_at DESC"), text("id DESC")),
        Index("ix_scans_active", "status",
              postgresql_where=text("status IN ('queued', 'running', 'awaiting_approval')"),
              sqlite_where=text("status IN ('queued', 'running', 'awaiting_approval')")))


class StageRunRow(Base):
    __tablename__ = "stage_runs"
    scan_id: Mapped[str] = mapped_column(String(32), ForeignKey("scans.id", ondelete="CASCADE"), primary_key=True)
    stage: Mapped[str] = mapped_column(String(16), primary_key=True)
    status: Mapped[str] = mapped_column(String(20))
    started_at: Mapped[float | None]
    finished_at: Mapped[float | None]
    error: Mapped[str] = mapped_column(default="")
    counts: Mapped[dict[str, Any]] = mapped_column(default=dict)            # {items, note, adapters}
    __table_args__ = (one_of("status", [s.value for s in RunStatus]),)


class StageOutput(Base):
    """What a stage produced, so a scan resumes from the first unfinished stage (B6)."""
    __tablename__ = "stage_outputs"
    scan_id: Mapped[str] = mapped_column(String(32), ForeignKey("scans.id", ondelete="CASCADE"), primary_key=True)
    stage: Mapped[str] = mapped_column(String(16), primary_key=True)
    items: Mapped[list[Any]] = mapped_column(default=list)


class ScanSchedule(Base):
    __tablename__ = "scan_schedules"
    id: Mapped[str] = _id()
    lab_id: Mapped[str] = _ref("labs.id")
    owner_id: Mapped[str] = _ref("users.id", ondelete="RESTRICT")
    targets: Mapped[list[Any]] = mapped_column(default=list)
    techniques: Mapped[list[Any]] = mapped_column(default=list)
    rate_profile: Mapped[str] = mapped_column(String(16), default="balanced")
    kind: Mapped[str] = mapped_column(String(8))
    every_hours: Mapped[int | None]
    time_of_day: Mapped[str | None] = mapped_column(String(5))
    weekday: Mapped[int | None]
    next_run: Mapped[float]
    enabled: Mapped[bool] = mapped_column(default=True)
    # No foreign keys here: scans already reference schedules, and the pair would be circular.
    last_scan_id: Mapped[str | None] = mapped_column(String(32))
    pending_scan_id: Mapped[str | None] = mapped_column(String(32))
    __table_args__ = (one_of("kind", ("hours", "daily", "weekly")), Index(None, "enabled", "next_run"), Index(None, "lab_id"))


# ── findings ──────────────────────────────────────────────────────────────

class FindingRow(Base):
    __tablename__ = "findings"
    id: Mapped[str] = _id()
    lab_id: Mapped[str] = _ref("labs.id")
    owner_id: Mapped[str] = _ref("users.id", ondelete="RESTRICT")
    source: Mapped[str] = mapped_column(String(8))
    fingerprint: Mapped[str] = mapped_column(String(40))
    asset_id: Mapped[str | None] = _ref("assets.id", null=True)
    service_id: Mapped[str | None] = _ref("services.id", null=True)
    title: Mapped[str]
    category: Mapped[str] = mapped_column(default="")
    cve: Mapped[list[Any]] = mapped_column(default=list)
    cwe: Mapped[str] = mapped_column(default="")
    cvss: Mapped[float] = mapped_column(default=0.0)
    band: Mapped[str] = mapped_column(String(8))
    risk_score: Mapped[float] = mapped_column(default=0.0)
    status: Mapped[str] = mapped_column(String(16), default=FindingStatus.DETECTED.value)
    remediation_note: Mapped[str] = mapped_column(default="")
    accepted_until: Mapped[float | None]
    first_seen_scan: Mapped[str | None] = _ref("scans.id", null=True)
    last_seen_scan: Mapped[str | None] = _ref("scans.id", null=True)
    created_at: Mapped[float] = _now()
    updated_at: Mapped[float] = _now()
    __table_args__ = (
        UniqueConstraint("lab_id", "owner_id", "fingerprint"),
        one_of("source", ("pipeline", "agent")), one_of("band", [b.value for b in Band]),
        one_of("status", [s.value for s in FindingStatus]),
        Index("ix_findings_lab_risk", "lab_id", text("risk_score DESC"), text("id DESC")),
        Index("ix_findings_lab_status_risk", "lab_id", "status", text("risk_score DESC"), text("id DESC")),
        Index("ix_findings_lab_owner_risk", "lab_id", "owner_id", text("risk_score DESC"), text("id DESC")))


class ObservationRow(Base):
    """One sighting by one scanner. Never updated, never deleted by a later scan (D3)."""
    __tablename__ = "observations"
    id: Mapped[int] = _seq()
    finding_id: Mapped[str] = _ref("findings.id")
    scan_id: Mapped[str | None] = _ref("scans.id", null=True)
    tool_run_id: Mapped[str | None] = _ref("tool_runs.id", null=True)
    scanner: Mapped[str] = mapped_column(String(32))
    rule_id: Mapped[str]
    raw_hash: Mapped[str] = mapped_column(String(64))
    raw: Mapped[dict[str, Any]] = mapped_column(default=dict)
    seen_at: Mapped[float] = _now()
    __table_args__ = (Index("ix_observations_finding_recent", "finding_id", text("seen_at DESC")), Index(None, "scan_id"),
                      Index(None, "tool_run_id"))


class FindingEvent(Base):
    __tablename__ = "finding_events"
    id: Mapped[int] = _seq()
    finding_id: Mapped[str] = _ref("findings.id")
    at: Mapped[float] = _now()
    actor: Mapped[str] = mapped_column(String(64))
    from_status: Mapped[str] = mapped_column(String(16))
    to_status: Mapped[str] = mapped_column(String(16))
    reason: Mapped[str] = mapped_column(default="")
    scan_id: Mapped[str | None] = _ref("scans.id", null=True)
    __table_args__ = (Index(None, "finding_id", "id"),)


class EvidenceRow(Base):
    """The file itself is in data_dir/evidence/<sha[:2]>/<sha>."""
    __tablename__ = "evidence"
    id: Mapped[str] = _id()
    finding_id: Mapped[str | None] = _ref("findings.id", null=True)
    scan_id: Mapped[str | None] = _ref("scans.id", null=True)
    kind: Mapped[str] = mapped_column(String(24))
    sha256: Mapped[str] = mapped_column(String(64))
    size: Mapped[int] = mapped_column(default=0)
    path: Mapped[str]
    summary: Mapped[dict[str, Any]] = mapped_column(default=dict)           # what a student may see (G19)
    created_at: Mapped[float] = _now()
    __table_args__ = (Index(None, "finding_id"), Index(None, "scan_id"), Index(None, "sha256"))


class Approval(Base):
    __tablename__ = "approvals"
    id: Mapped[str] = _id()
    scan_id: Mapped[str | None] = _ref("scans.id", null=True)
    tool_run_id: Mapped[str | None] = _ref("tool_runs.id", null=True)
    finding_id: Mapped[str | None] = _ref("findings.id", null=True)
    lab_id: Mapped[str] = _ref("labs.id")
    technique: Mapped[str] = mapped_column(String(64))
    target: Mapped[str]
    requested_by: Mapped[str] = _ref("users.id", ondelete="RESTRICT")
    status: Mapped[str] = mapped_column(String(16), default="pending")
    decided_by: Mapped[str | None] = _ref("users.id", null=True)
    decided_at: Mapped[float | None]
    reason: Mapped[str] = mapped_column(default="")
    created_at: Mapped[float] = _now()
    __table_args__ = (one_of("status", APPROVAL_STATUS), Index(None, "status", "scan_id"), Index(None, "lab_id", "status"))


# ── agent and proxy ───────────────────────────────────────────────────────

class AgentSession(Base):
    __tablename__ = "agent_sessions"
    id: Mapped[str] = _id()
    lab_id: Mapped[str] = _ref("labs.id")
    owner_id: Mapped[str] = _ref("users.id")
    title: Mapped[str] = mapped_column(default="")
    model_id: Mapped[str] = mapped_column(default="")
    mode: Mapped[str] = mapped_column(String(8), default=Mode.PLAN.value)
    plan: Mapped[dict[str, Any] | None] = mapped_column(JsonOrNull)               # domain.agent_plan.Plan (M11)
    plan_rev: Mapped[int] = mapped_column(default=0)
    approved_rev: Mapped[int | None]
    plan_approved_at: Mapped[float | None]
    memory: Mapped[dict[str, Any]] = mapped_column(default=dict)                   # working memory (G81): inventory, hypotheses, tried
    status: Mapped[str] = mapped_column(String(20), default="idle")
    created_at: Mapped[float] = _now()
    last_active_at: Mapped[float] = _now()
    __table_args__ = (one_of("mode", [m.value for m in Mode]), one_of("status", SESSION_STATUS),
                      Index("ix_agent_sessions_owner_recent", "owner_id", text("last_active_at DESC")))


class AgentMessage(Base):
    __tablename__ = "agent_messages"
    id: Mapped[int] = _seq()
    session_id: Mapped[str] = _ref("agent_sessions.id")
    role: Mapped[str] = mapped_column(String(16))
    content: Mapped[str] = mapped_column(default="")
    tool_calls: Mapped[list[Any]] = mapped_column(default=list)
    attachments: Mapped[list[Any]] = mapped_column(Json, default=list, server_default=text("'[]'"), nullable=False)
    tokens_in: Mapped[int] = mapped_column(default=0)
    tokens_out: Mapped[int] = mapped_column(default=0)
    created_at: Mapped[float] = _now()
    __table_args__ = (one_of("role", ("user", "assistant", "tool", "system")), Index(None, "session_id", "id"))


class ToolRun(Base):
    __tablename__ = "tool_runs"
    id: Mapped[str] = _id()
    lab_id: Mapped[str] = _ref("labs.id")
    owner_id: Mapped[str] = _ref("users.id")
    session_id: Mapped[str | None] = _ref("agent_sessions.id", null=True)
    task_ref: Mapped[str | None] = mapped_column(String(8))
    tool: Mapped[str] = mapped_column(String(64))
    args: Mapped[dict[str, Any]] = mapped_column(default=dict)
    klass: Mapped[str] = mapped_column(String(16))
    status: Mapped[str] = mapped_column(String(20), default="queued")
    queue: Mapped[str] = mapped_column(String(16), default="")
    approval_id: Mapped[str | None] = mapped_column(String(32))             # approvals.tool_run_id is the foreign key
    result_ref: Mapped[str] = mapped_column(default="")
    error: Mapped[str] = mapped_column(default="")
    created_at: Mapped[float] = _now()
    started_at: Mapped[float | None]
    finished_at: Mapped[float | None]
    __table_args__ = (one_of("klass", TOOL_RUN_KLASS), one_of("status", TOOL_RUN_STATUS),
                      Index("ix_tool_runs_owner_recent", "owner_id", text("created_at DESC")), Index(None, "session_id", "task_ref"))


class HttpFlow(Base):
    __tablename__ = "http_flows"
    id: Mapped[int] = _seq()
    lab_id: Mapped[str] = _ref("labs.id")
    owner_id: Mapped[str] = _ref("users.id")
    session_id: Mapped[str | None] = _ref("agent_sessions.id", null=True)
    tool_run_id: Mapped[str | None] = _ref("tool_runs.id", null=True)
    ts: Mapped[float] = _now()
    method: Mapped[str] = mapped_column(String(16))
    url: Mapped[str]
    host: Mapped[str] = mapped_column(String(255))
    ip: Mapped[str] = mapped_column(String(64), default="")
    status: Mapped[int | None]
    req_headers: Mapped[dict[str, Any]] = mapped_column(default=dict)
    resp_headers: Mapped[dict[str, Any]] = mapped_column(default=dict)
    req_body_ref: Mapped[str] = mapped_column(String(64), default="")
    resp_body_ref: Mapped[str] = mapped_column(String(64), default="")
    content_type: Mapped[str] = mapped_column(default="")
    duration_ms: Mapped[int | None]
    verdict: Mapped[str] = mapped_column(String(8))
    reason: Mapped[str] = mapped_column(default="")
    meta: Mapped[dict[str, Any]] = mapped_column(default=dict)                     # CDP initiator, browser context, console/CSP errors (G82)
    __table_args__ = (one_of("verdict", ("allowed", "denied")), Index(None, "session_id", "ts"), Index(None, "owner_id", "host"))


# ── operations ────────────────────────────────────────────────────────────

class AuditEvent(Base):
    """Hash chain, kept for ever. No foreign keys: it outlives what it describes."""
    __tablename__ = "audit_events"
    seq: Mapped[int] = mapped_column(Counter, primary_key=True, autoincrement=False)
    ts: Mapped[float]
    actor: Mapped[str] = mapped_column(String(64))
    actor_type: Mapped[str] = mapped_column(String(16))
    lab_id: Mapped[str | None] = mapped_column(String(32))
    session_id: Mapped[str | None] = mapped_column(String(32))
    ip: Mapped[str] = mapped_column(default="")
    action: Mapped[str] = mapped_column(String(64))
    data: Mapped[dict[str, Any]] = mapped_column(default=dict)
    prev: Mapped[str] = mapped_column(String(64))
    hash: Mapped[str] = mapped_column(String(64))
    __table_args__ = (Index(None, "lab_id", "seq"), Index(None, "actor", "seq"), Index(None, "action"))


class AuditHead(Base):
    """One row, locked while an event is added, so two writers cannot fork the chain."""
    __tablename__ = "audit_head"
    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=False)
    seq: Mapped[int] = mapped_column(Counter, default=0)
    hash: Mapped[str] = mapped_column(String(64), default="")
    __table_args__ = (CheckConstraint("id = 1", name="single_row"),)


class Alert(Base):
    __tablename__ = "alerts"
    id: Mapped[int] = _seq()
    lab_id: Mapped[str] = _ref("labs.id")
    kind: Mapped[str] = mapped_column(String(24))
    severity: Mapped[str] = mapped_column(String(8))
    message: Mapped[str]
    created_at: Mapped[float] = _now()
    acked_by: Mapped[str | None] = _ref("users.id", null=True)
    acked_at: Mapped[float | None]
    __table_args__ = (one_of("kind", ALERT_KINDS), Index(None, "lab_id", "id"))


class EventRow(Base):
    __tablename__ = "events"
    id: Mapped[int] = _seq()
    lab_id: Mapped[str] = _ref("labs.id")
    kind: Mapped[str] = mapped_column(String(32))
    data: Mapped[dict[str, Any]] = mapped_column(default=dict)
    created_at: Mapped[float] = _now()
    __table_args__ = (Index(None, "lab_id", "id"),)


class Report(Base):
    __tablename__ = "reports"
    id: Mapped[str] = _id()
    lab_id: Mapped[str] = _ref("labs.id")
    owner_id: Mapped[str] = _ref("users.id", ondelete="RESTRICT")
    scan_id: Mapped[str | None] = _ref("scans.id", null=True)
    kind: Mapped[str] = mapped_column(String(16))
    path: Mapped[str]
    sha256: Mapped[str] = mapped_column(String(64))
    created_by: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[float] = _now()
    __table_args__ = (one_of("kind", ("executive", "technical")), Index("ix_reports_lab_recent", "lab_id", text("created_at DESC")))


class AiOutput(Base):
    __tablename__ = "ai_outputs"
    id: Mapped[int] = _seq()
    kind: Mapped[str] = mapped_column(String(16))
    subject: Mapped[str] = mapped_column(String(80))
    provider: Mapped[str] = mapped_column(String(64))
    model: Mapped[str] = mapped_column(String(128))
    prompt_version: Mapped[str] = mapped_column(String(16))
    output: Mapped[dict[str, Any]] = mapped_column(default=dict)
    tokens_in: Mapped[int] = mapped_column(default=0)
    tokens_out: Mapped[int] = mapped_column(default=0)
    created_at: Mapped[float] = _now()
    __table_args__ = (one_of("kind", ("explain", "summary")), UniqueConstraint("kind", "subject", "model", "prompt_version"))


class LlmUsage(Base):
    __tablename__ = "llm_usage"
    id: Mapped[int] = _seq()
    user_id: Mapped[str] = _ref("users.id")
    lab_id: Mapped[str | None] = _ref("labs.id", null=True)
    at: Mapped[float] = _now()
    kind: Mapped[str] = mapped_column(String(16))
    provider: Mapped[str] = mapped_column(String(64))
    model: Mapped[str] = mapped_column(String(128))
    tokens_in: Mapped[int] = mapped_column(default=0)
    tokens_out: Mapped[int] = mapped_column(default=0)
    cost: Mapped[float] = mapped_column(default=0.0)
    __table_args__ = (Index(None, "user_id", "at"), Index(None, "lab_id", "at"))
