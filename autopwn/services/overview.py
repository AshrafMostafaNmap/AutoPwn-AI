"""The numbers of a lab's first page (G33)."""
from __future__ import annotations

from dataclasses import dataclass

from sqlalchemy import func, select

from ..db.tables import Alert, Approval, FindingRow, ObservationRow, ScanRow
from ..domain import Band, FindingStatus
from ..domain.risk import band_of
from . import findings
from .access import authorize
from .core import Actor, Core
from .findings import OPEN

SOON = 7 * 86400.0
TREND = 12                              # scans


@dataclass(frozen=True)
class TrendPoint:
    """What one finished scan saw."""
    scan_id: str
    at: float
    bands: dict[str, int]


@dataclass(frozen=True)
class Overview:
    open: dict[str, int]
    risk: float                         # the sum over open findings
    validated: int
    trend: list[TrendPoint]
    approvals: int
    alerts: int
    expiring: int                       # accepted risks that end within a week


def get(core: Core, actor: Actor, lab_id: str) -> Overview:
    with core.db.session() as s:
        authorize(s, actor, "alerts.read", lab_id)                      # staff (03 section 3)

        def count(table, *where) -> int:
            return s.scalar(select(func.count()).select_from(table).where(table.lab_id == lab_id, *where)) or 0
        risk = s.scalar(select(func.sum(FindingRow.risk_score)).where(FindingRow.lab_id == lab_id, FindingRow.status.in_(OPEN)))
        recent = s.execute(select(ScanRow.id, ScanRow.finished_at).where(
            ScanRow.lab_id == lab_id, ScanRow.status.in_(("completed", "partial")), ScanRow.finished_at.is_not(None))
            .order_by(ScanRow.finished_at.desc(), ScanRow.id.desc()).limit(TREND)).all()
        seen: dict[str, dict[str, int]] = {}
        recent_ids = {r.id for r in recent}
        if recent_ids:
            for scan_id, cvss in s.execute(
                    select(ObservationRow.scan_id, findings.observed_cvss())
                    .where(ObservationRow.scan_id.in_(recent_ids)).group_by(ObservationRow.scan_id, ObservationRow.finding_id)):
                bands = seen.setdefault(scan_id, {})
                band = band_of(cvss).value
                bands[band] = bands.get(band, 0) + 1
        trend = [TrendPoint(r.id, r.finished_at, {b.value: seen.get(r.id, {}).get(b.value, 0) for b in Band}) for r in reversed(recent)]
        now = core.clock()
        return Overview(findings.summary(s, lab_id), round(risk or 0.0, 1), count(FindingRow, FindingRow.status == FindingStatus.VALIDATED.value),
                        trend, count(Approval, Approval.status == "pending"), count(Alert, Alert.acked_at.is_(None)),
                        count(FindingRow, FindingRow.status == FindingStatus.RISK_ACCEPTED.value,
                              FindingRow.accepted_until > now, FindingRow.accepted_until <= now + SOON))
