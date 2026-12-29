"""Shared primitives and base models for the AutoPwn HTTP API."""
from __future__ import annotations

from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field

Text = Annotated[str, Field(max_length=500)]
Role = Literal["admin", "supervisor", "viewer", "student"]
Band = Literal["critical", "high", "medium", "low", "info"]
FindingStatus = Literal["detected", "validated", "false_positive", "risk_accepted", "fixed", "not_observed"]
RunStatus = Literal["queued", "running", "awaiting_approval", "completed", "partial", "failed", "cancelled", "skipped"]
Technique = Literal["discovery", "port_scan", "vuln_scan", "web", "validation"]
Rate = Literal["quiet", "balanced", "aggressive"]
Criticality = Literal["low", "medium", "high"]


class In(BaseModel):
    """A request body: an unknown field is a mistake, not something to ignore."""
    model_config = ConfigDict(extra="forbid")


class Out(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class Problem(Out):
    code: str
    message: str


class PageOut[T](Out):
    items: list[T]
    next: str | None = None


class Health(Out):
    status: Literal["ok", "degraded"]
    version: str
    database: bool
    queue: bool


class Stats(Out):
    version: str
    database: bool
    queue: bool
    scans_running: int
    scans_waiting: int
    evidence_bytes: int
    database_bytes: int
    disk_free_bytes: int
    services: Annotated[dict[str, float], Field(description="name: seconds since it was last seen")]
