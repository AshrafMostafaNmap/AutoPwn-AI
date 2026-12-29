"""Scan and schedule schemas."""
from __future__ import annotations

from typing import Annotated, Literal

from pydantic import Field, field_validator

from .common import In, Out, Rate, RunStatus, Technique, Text

ScheduleKind = Literal["hours", "daily", "weekly"]


class NewScan(In):
    lab_id: Annotated[str, Field(max_length=32)]
    targets: Annotated[list[Text], Field(min_length=1, max_length=64)]
    techniques: Annotated[list[Technique], Field(description="empty: everything you may use")] = []
    rate_profile: Rate = "balanced"


class Scan(Out):
    id: str
    lab_id: str
    requested_by: str
    schedule_id: str | None
    status: RunStatus
    targets_requested: list[str]
    techniques: list[str]
    rate_profile: Rate
    cancel_requested: bool
    error: str
    created_at: float
    started_at: float | None
    finished_at: float | None


class StageRun(Out):
    stage: str
    status: RunStatus
    started_at: float | None
    finished_at: float | None
    error: str
    items: int
    note: str
    adapters: dict[str, str]


class ScanDetail(Scan):
    stages: list[StageRun]


class ScheduleCreate(In):
    targets: Annotated[list[Text], Field(min_length=1, max_length=64)]
    techniques: list[Technique] = []
    rate_profile: Rate = "balanced"
    kind: ScheduleKind
    every_hours: Annotated[int | None, Field(ge=1, le=720)] = None
    time_of_day: Annotated[str | None, Field(max_length=5, description="HH:MM, UTC")] = None
    weekday: Annotated[int | None, Field(ge=0, le=6, description="0 is Monday")] = None
    enabled: bool = True


class SchedulePatch(In):
    targets: Annotated[list[Text], Field(min_length=1, max_length=64)] | None = None
    techniques: list[Technique] | None = None
    rate_profile: Rate | None = None
    kind: ScheduleKind | None = None
    every_hours: Annotated[int | None, Field(ge=1, le=720)] = None
    time_of_day: Annotated[str | None, Field(max_length=5, description="HH:MM, UTC")] = None
    weekday: Annotated[int | None, Field(ge=0, le=6, description="0 is Monday")] = None
    enabled: bool | None = None

    @field_validator("targets", "techniques", "rate_profile", "kind", "enabled", mode="before")
    @classmethod
    def _reject_explicit_null(cls, value: object) -> object:
        if value is None:
            raise ValueError("cannot be null")
        return value


class Schedule(Out):
    id: str
    lab_id: str
    targets: list[str]
    techniques: list[str]
    rate_profile: Rate
    kind: ScheduleKind
    every_hours: int | None
    time_of_day: str | None
    weekday: int | None
    next_run: float
    enabled: bool
    pending_scan_id: str | None
