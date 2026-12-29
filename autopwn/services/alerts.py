"""What needs a supervisor's attention, inside the dashboard only (G21, G40)."""
from __future__ import annotations

from collections import Counter

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..db.findings import Recorded
from ..db.paging import Page, page
from ..db.tables import Alert, ScanRow
from ..domain import Band, RunStatus
from . import audit, events
from .access import authorize
from .core import Actor, Core
from .errors import NotFound


def add(core: Core, s: Session, lab_id: str, kind: str, message: str, severity: Band = Band.MEDIUM) -> None:
    s.add(Alert(lab_id=lab_id, kind=kind, severity=severity.value, message=message, created_at=core.clock()))


def after_scan(core: Core, scan_id: str, recorded: list[Recorded], status: RunStatus, error: str) -> None:
    """One alert for all new serious findings of a scan, one per finding that came back, one if the scan went wrong."""
    with core.db.session() as s:
        scan = s.get(ScanRow, scan_id)
        where = ", ".join(scan.targets_requested)[:200]
        new = Counter(r.row.band for r in recorded if r.new)
        serious = [f"{new[b.value]} {b.value}" for b in (Band.CRITICAL, Band.HIGH) if new[b.value]]
        if serious:
            worst = Band.CRITICAL if new[Band.CRITICAL.value] else Band.HIGH
            add(core, s, scan.lab_id, "finding_high", f"{' and '.join(serious)} new finding(s) on {where}", worst)
        for r in recorded:
            if r.transition and r.transition.regression:
                add(core, s, scan.lab_id, "regression", f"fixed before, seen again: {r.row.title}", Band(r.row.band))
        if status in (RunStatus.FAILED, RunStatus.PARTIAL):
            why = error or "a scanner failed or the testing window closed"
            add(core, s, scan.lab_id, "scan_failed", f"the scan of {where} ended as {status.value}: {why}"[:500])
        raised, lab_id = bool(s.new), scan.lab_id
    if raised:
        events.publish(core, lab_id, "alerts.changed")


def listing(core: Core, actor: Actor, lab_id: str, *, open_only: bool = False, limit: int = 50, after: str | None = None) -> Page[Alert]:
    with core.db.session() as s:
        authorize(s, actor, "alerts.read", lab_id)
        query = select(Alert).where(Alert.lab_id == lab_id)
        return page(s, query.where(Alert.acked_at.is_(None)) if open_only else query, (Alert.id,), limit=limit, after=after)


def acknowledge(core: Core, actor: Actor, alert_id: int) -> Alert:
    with core.db.session() as s:
        alert = s.get(Alert, alert_id)
        if alert is None:
            raise NotFound("no such alert")
        try:
            authorize(s, actor, "alerts.ack", alert.lab_id)
        except NotFound:
            raise NotFound("no such alert") from None
        if alert.acked_at is None:
            alert.acked_by, alert.acked_at = actor.id, core.clock()
            audit.record(core, s, actor, "alert.acknowledged", alert.lab_id, alert=alert.id)
        return alert
