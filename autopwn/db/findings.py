"""The one writer of findings, for the pipeline and for the agent (D2).

A finding is one row per lab, owner and fingerprint. Seeing it again adds observations and fills
in what is new; it never empties what an earlier scan found (D3), and its state only moves
through the state machine (D1).
"""
from __future__ import annotations

import re
import time
from collections.abc import Iterable
from dataclasses import dataclass

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from ..domain import Criticality, Exposure, Finding, Service, from_dict, to_dict
from ..domain.finding_state import Event, InvalidTransition, Transition, apply
from ..domain.findings import FindingStatus
from ..domain.risk import band_of, risk_score
from .tables import AssetRow, FindingEvent, FindingRow, Lab, ObservationRow, ServiceRow
from .values import storable


@dataclass(frozen=True)
class Origin:
    """Who found something, and during what."""
    lab_id: str
    owner_id: str
    source: str                         # pipeline | agent
    scan_id: str | None = None
    tool_run_id: str | None = None
    session_id: str | None = None       # the agent session, so its HTTP flows are scoped to it

    @property
    def actor(self) -> str:
        return "agent" if self.source == "agent" else "pipeline"


@dataclass(frozen=True)
class Recorded:
    """What recording did to one finding."""
    row: FindingRow
    new: bool
    transition: Transition | None = None


def lock_lab(s: Session, lab_id: str) -> Lab:
    """One writer at a time per lab, so two scans never insert the same finding or asset."""
    return s.scalars(select(Lab).where(Lab.id == lab_id).with_for_update()).one()


def upsert_asset(s: Session, origin: Origin, address: str, hostname: str = "") -> AssetRow:
    row = s.scalar(select(AssetRow).where(AssetRow.lab_id == origin.lab_id, AssetRow.address == address))
    if row is None:
        row = AssetRow(lab_id=origin.lab_id, address=address, first_seen_scan=origin.scan_id)
        s.add(row)
    row.hostname = storable(hostname) or row.hostname or ""
    row.last_seen_scan, row.last_seen_at = origin.scan_id or row.last_seen_scan, time.time()
    s.flush()
    return row


def upsert_service(s: Session, origin: Origin, service: Service) -> ServiceRow:
    asset = upsert_asset(s, origin, service.address)
    row = s.scalar(select(ServiceRow).where(ServiceRow.asset_id == asset.id, ServiceRow.port == service.port,
                                            ServiceRow.protocol == service.protocol))
    if row is None:
        row = ServiceRow(asset_id=asset.id, port=service.port, protocol=service.protocol, first_seen_scan=origin.scan_id)
        s.add(row)
    for name in ("name", "product", "version", "banner"):       # a lighter scan does not empty what a deeper one saw
        setattr(row, name, storable(getattr(service, name)) or getattr(row, name) or "")
    row.last_seen_scan, row.last_seen_at = origin.scan_id or row.last_seen_scan, time.time()
    s.flush()
    return row


def record_observations(s: Session, origin: Origin, findings: Iterable[Finding]) -> list[Recorded]:
    """Add what a scan or a tool run saw. Recording the same run again replaces its own observations only."""
    if not (origin.scan_id or origin.tool_run_id):
        raise ValueError("observations come from a scan or a tool run")
    lab = lock_lab(s, origin.lab_id)
    run = ObservationRow.scan_id == origin.scan_id if origin.scan_id else ObservationRow.tool_run_id == origin.tool_run_id
    s.execute(delete(ObservationRow).where(run))
    return [_record(s, lab, origin, from_dict(Finding, storable(to_dict(f)))) for f in findings]


def _record(s: Session, lab: Lab, origin: Origin, f: Finding) -> Recorded:
    asset = upsert_asset(s, origin, f.address)
    row = s.scalar(select(FindingRow).where(FindingRow.lab_id == lab.id, FindingRow.owner_id == origin.owner_id,
                                            FindingRow.fingerprint == f.fingerprint))
    new = row is None
    if new:
        row = FindingRow(lab_id=lab.id, owner_id=origin.owner_id, source=origin.source, fingerprint=f.fingerprint,
                         title=f.title, cvss=0.0, cve=[], band=f.band.value, status=FindingStatus.DETECTED.value,
                         first_seen_scan=origin.scan_id)
        s.add(row)
    row.asset_id = asset.id
    row.service_id = s.scalar(select(ServiceRow.id).where(ServiceRow.asset_id == asset.id, ServiceRow.port == f.port,
                                                          ServiceRow.protocol == f.protocol)) or row.service_id
    row.category, row.cwe = f.category or row.category, f.cwe or row.cwe or ""
    row.cve = sorted({*row.cve, *f.cve})
    row.cvss = max(row.cvss, f.cvss)
    _score(row, asset, lab)
    row.last_seen_scan, row.updated_at = origin.scan_id or row.last_seen_scan, time.time()
    s.flush()
    s.add_all(ObservationRow(finding_id=row.id, scan_id=origin.scan_id, tool_run_id=origin.tool_run_id, scanner=o.scanner,
                             rule_id=o.rule_id, raw_hash=o.raw_hash, raw=to_dict(o), seen_at=o.seen_at) for o in f.observations)
    moved = None if new else move(s, row, Event.OBSERVED, actor=origin.actor, scan_id=origin.scan_id)
    return Recorded(row, new, moved)


def _score(row: FindingRow, asset: AssetRow, lab: Lab) -> None:
    row.band = band_of(row.cvss).value
    row.risk_score = risk_score(row.cvss, Criticality(asset.criticality) if asset.criticality else None,
                                Exposure(lab.exposure) if lab.exposure else None)


def rescore(s: Session, lab: Lab, asset: AssetRow | None = None) -> None:
    """After the lab's exposure or an asset's criticality changed."""
    query = select(FindingRow, AssetRow).join(AssetRow, FindingRow.asset_id == AssetRow.id).where(FindingRow.lab_id == lab.id)
    for row, host in s.execute(query if asset is None else query.where(AssetRow.id == asset.id)).all():
        _score(row, host, lab)


def move(s: Session, row: FindingRow, event: Event, *, actor: str, reason: str = "", until: float | None = None,
         scan_id: str | None = None, at: float | None = None) -> Transition | None:
    """Change the state through the state machine and keep the change in the history. Raises InvalidTransition."""
    transition = apply(FindingStatus(row.status), event, reason=reason, until=until)
    if transition is None:
        return None
    row.status, row.updated_at = transition.after.value, time.time() if at is None else at
    row.accepted_until = until if event is Event.ACCEPT_RISK else None
    s.add(FindingEvent(finding_id=row.id, actor=actor, from_status=transition.before.value, to_status=transition.after.value,
                       reason=reason, scan_id=scan_id, at=row.updated_at))
    return transition


def record_verdict(s: Session, row: FindingRow, f: Finding, *, scan_id: str | None = None, actor: str = "pipeline") -> None:
    """What a safe check concluded. Only a confirmation moves the state, and never against a person's decision."""
    if f.verdict is None:
        return
    note = storable(f"{f.verdict.value.replace('_', ' ')}: {f.verdict_note}")
    if f.verdict.value == "confirmed":
        try:
            if move(s, row, Event.VALIDATED, actor=actor, reason=note, scan_id=scan_id):
                return
        except InvalidTransition:
            pass
    s.add(FindingEvent(finding_id=row.id, actor=actor, from_status=row.status, to_status=row.status, reason=note, scan_id=scan_id))


@dataclass(frozen=True)
class Coverage:
    """What a finished scan really looked at."""
    live: set[str]                              # hosts that answered
    open: set[tuple[str, int, str]]             # (address, port, protocol)
    scanners: set[str]                          # that completed everything they were given


def completed_scanners(adapters: dict[str, str]) -> set[str]:
    """Scanners all of whose present runs completed: for "nuclei", at least one leg must be present,
    all present legs must complete, and httpx must not have failed/partially probed."""
    runs: dict[str, list[str]] = {}
    for label, status in adapters.items():
        runs.setdefault(re.split(r"[\[ ]", label)[0], []).append(status)
    out = {name for name, statuses in runs.items() if statuses and all(status == "completed" for status in statuses)}
    if "nuclei" in out and adapters.get("httpx") not in (None, "completed"):
        out.discard("nuclei")
    return out


def mark_not_observed(s: Session, origin: Origin, seen: Coverage) -> list[FindingRow]:
    """Findings this scan could have seen and did not. A host that is off, a scanner that failed and an issue only
    the agent reported say nothing."""
    query = (select(FindingRow, AssetRow.address, ServiceRow.port, ServiceRow.protocol)
             .join(AssetRow, FindingRow.asset_id == AssetRow.id).outerjoin(ServiceRow, FindingRow.service_id == ServiceRow.id)
             .where(FindingRow.lab_id == origin.lab_id, FindingRow.owner_id == origin.owner_id, AssetRow.address.in_(seen.live),
                    FindingRow.last_seen_scan.is_distinct_from(origin.scan_id),
                    FindingRow.status.in_((FindingStatus.DETECTED.value, FindingStatus.VALIDATED.value))))
    gone = []
    for row, address, port, protocol in s.execute(query).all():
        scanners = set(s.scalars(select(ObservationRow.scanner).where(ObservationRow.finding_id == row.id,
                                                                      ObservationRow.scan_id.is_not(None))))
        closed = port is not None and (protocol or "").lower() == "tcp" and (address, port, protocol) not in seen.open
        if scanners and (closed or scanners <= seen.scanners):
            why = f"port {port} is closed" if closed else f"{', '.join(sorted(scanners))} did not report it again"
            move(s, row, Event.NOT_OBSERVED, actor=origin.actor, reason=why, scan_id=origin.scan_id)
            gone.append(row)
    return gone
