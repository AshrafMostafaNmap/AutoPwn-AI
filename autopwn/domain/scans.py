"""Pipeline runs: the ordered stages and their state."""
from __future__ import annotations

import enum
from dataclasses import dataclass, field

# The order of the pipeline, in one place. Stage 9 (dashboard and reports) reads what these produce.
STAGES = ("scope", "discovery", "enumeration", "vulnscan", "normalize", "validate", "risk", "evidence")


class RunStatus(enum.StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    AWAITING_APPROVAL = "awaiting_approval"
    COMPLETED = "completed"
    PARTIAL = "partial"                 # finished, but a scanner failed; the other results are kept
    FAILED = "failed"
    CANCELLED = "cancelled"
    SKIPPED = "skipped"                 # stages only

    @property
    def finished(self) -> bool:
        return self not in (RunStatus.QUEUED, RunStatus.RUNNING, RunStatus.AWAITING_APPROVAL)


@dataclass
class StageRun:
    stage: str
    status: RunStatus = RunStatus.QUEUED
    started_at: float | None = None
    finished_at: float | None = None
    items: int = 0
    adapters: dict[str, str] = field(default_factory=dict)      # adapter: "completed" or "failed: reason"
    error: str = ""
    note: str = ""


@dataclass
class Scan:
    id: str
    lab_id: str = ""
    targets: list[str] = field(default_factory=list)            # resolved IPs and CIDRs, never names
    techniques: list[str] = field(default_factory=list)
    rate_profile: str = "balanced"
    status: RunStatus = RunStatus.QUEUED
    stages: list[StageRun] = field(default_factory=list)

    def stage(self, name: str) -> StageRun | None:
        return next((s for s in self.stages if s.stage == name), None)
