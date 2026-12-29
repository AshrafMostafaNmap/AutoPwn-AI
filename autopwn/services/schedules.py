"""Scans that repeat: every few hours, daily or weekly (G14). Beat calls `run_due` every minute.

Times of day are UTC, like every stored time. A run that comes due while the last one is going
waits in the queue, at most one per schedule (G24).
"""
from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..db.tables import ScanRow, ScanSchedule, User
from ..domain import PROFILES, RunStatus
from . import alerts, audit, scans
from .access import authorize
from .core import Actor, Core
from .errors import Invalid, NotFound, ServiceError
from .scans import PIPELINE_TECHNIQUES, ScanRequest

FIELDS = ("targets", "techniques", "rate_profile", "kind", "every_hours", "time_of_day", "weekday", "enabled")
BEAT = Actor("", "scheduler", "", kind="system")


def next_run(kind: str, after: float, *, every_hours: int | None = None, time_of_day: str | None = None, weekday: int | None = None) -> float:
    """The first time after `after`."""
    if kind == "hours":
        return after + every_hours * 3600
    hour, minute = map(int, time_of_day.split(":"))
    now = datetime.fromtimestamp(after, UTC)
    due = now.replace(hour=hour, minute=minute, second=0, microsecond=0)
    if kind == "weekly":
        due += timedelta(days=(weekday - now.weekday()) % 7)
    if due <= now:
        due += timedelta(days=7 if kind == "weekly" else 1)
    return due.timestamp()


def _check(row: ScanSchedule) -> None:
    if row.kind == "hours" and not (type(row.every_hours) is int and 1 <= row.every_hours <= 720):
        raise Invalid("every_hours is 1 to 720", "invalid_schedule")
    if row.kind in ("daily", "weekly") and not re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d", row.time_of_day or ""):
        raise Invalid("time_of_day is HH:MM, in UTC", "invalid_schedule")
    if row.kind == "weekly" and row.weekday not in range(7):
        raise Invalid("weekday is 0 (Monday) to 6 (Sunday)", "invalid_schedule")
    if row.kind not in ("hours", "daily", "weekly") or row.rate_profile not in PROFILES or not row.targets:
        raise Invalid("a schedule needs targets, a rate and a kind: hours, daily or weekly", "invalid_schedule")
    if set(row.techniques) - set(PIPELINE_TECHNIQUES):
        raise Invalid("unknown technique", "invalid_technique")


def listing(core: Core, actor: Actor, lab_id: str) -> list[ScanSchedule]:
    with core.db.session() as s:
        authorize(s, actor, "alerts.read", lab_id)                      # staff, viewers included
        return list(s.scalars(select(ScanSchedule).where(ScanSchedule.lab_id == lab_id).order_by(ScanSchedule.next_run)))


def create(core: Core, actor: Actor, lab_id: str, values: dict[str, Any]) -> ScanSchedule:
    with core.db.session() as s:
        authorize(s, actor, "schedules.manage", lab_id)
        row = ScanSchedule(lab_id=lab_id, owner_id=actor.id, techniques=[], rate_profile="balanced", enabled=True)
        _set(core, row, values)
        s.add(row)
        s.flush()
        audit.record(core, s, actor, "schedule.created", lab_id, schedule=row.id, after=_fields(row))
        return row


def _set(core: Core, row: ScanSchedule, values: dict[str, Any]) -> None:
    for name, value in values.items():
        if name not in FIELDS:
            raise Invalid(f"a schedule has no '{name}'")
        setattr(row, name, value)
    _check(row)
    row.next_run = next_run(row.kind, core.clock(), every_hours=row.every_hours, time_of_day=row.time_of_day, weekday=row.weekday)


def _fields(row: ScanSchedule) -> dict[str, Any]:
    return {name: getattr(row, name) for name in FIELDS}


def _managed(s: Session, actor: Actor, schedule_id: str) -> ScanSchedule:
    row = s.scalar(select(ScanSchedule).where(ScanSchedule.id == schedule_id).with_for_update())
    if row is None:
        raise NotFound("no such schedule")
    try:
        authorize(s, actor, "schedules.manage", row.lab_id)
    except NotFound:
        raise NotFound("no such schedule") from None
    return row


def update(core: Core, actor: Actor, schedule_id: str, values: dict[str, Any]) -> ScanSchedule:
    with core.db.session() as s:
        row = _managed(s, actor, schedule_id)
        before = _fields(row)
        _set(core, row, values)
        audit.record(core, s, actor, "schedule.updated", row.lab_id, schedule=row.id, **audit.changes(before, _fields(row)))
        return row


def delete(core: Core, actor: Actor, schedule_id: str) -> None:
    with core.db.session() as s:
        row = _managed(s, actor, schedule_id)
        s.delete(row)
        audit.record(core, s, actor, "schedule.deleted", row.lab_id, schedule=row.id, before=_fields(row))


def run_due(core: Core) -> int:
    """Start what is due. Returns how many scans were started."""
    with core.db.session() as s:
        due = list(s.scalars(select(ScanSchedule.id).where(ScanSchedule.enabled, ScanSchedule.next_run <= core.clock())))
    return sum(_run(core, schedule_id) for schedule_id in due)


def _run(core: Core, schedule_id: str) -> bool:
    """The policy is checked again at every run (F5), as the schedule's owner."""
    with core.db.session() as s:
        row = s.scalar(select(ScanSchedule).where(ScanSchedule.id == schedule_id).with_for_update(skip_locked=True))
        if row is None or not row.enabled or row.next_run > core.clock():
            return False                                                # another beat was faster
        row.next_run = next_run(row.kind, core.clock(), every_hours=row.every_hours, time_of_day=row.time_of_day, weekday=row.weekday)
        last = s.get(ScanRow, row.pending_scan_id) if row.pending_scan_id else None
        if last is not None and last.status == RunStatus.QUEUED.value:
            alerts.add(core, s, row.lab_id, "schedule_skipped", f"the scheduled scan of {', '.join(row.targets)} was skipped: "
                                                                "the one before it has not started yet")
            return False
        user = s.get(User, row.owner_id)
        owner = Actor(user.id, user.username, user.role, kind="system")
        wanted = ScanRequest(row.lab_id, list(row.targets), list(row.techniques), row.rate_profile)
    try:
        scan = scans.request(core, owner, wanted, schedule_id=schedule_id)
    except ServiceError as e:
        with core.db.session() as s:
            alerts.add(core, s, wanted.lab_id, "schedule_skipped", f"the scheduled scan of {', '.join(wanted.targets)} was refused: {e}")
        return False
    with core.db.session() as s:
        row = s.get(ScanSchedule, schedule_id)
        if row is not None:
            row.last_scan_id, row.pending_scan_id = row.pending_scan_id, scan.id
    return True
