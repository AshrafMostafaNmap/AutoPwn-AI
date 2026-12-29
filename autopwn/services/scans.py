"""Asking for a scan, following it, stopping it. The worker runs it."""
from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..db.paging import Page, page
from ..db.tables import Approval, ScanRow, StageRunRow, User
from ..domain import STAGES, RunStatus
from . import audit, policy
from .access import Access, access_to, authorize
from .core import Actor, Core
from .errors import Conflict, Forbidden, Invalid, NotFound, ServiceError, TooMany
from .queue import SCAN

PIPELINE_TECHNIQUES = ("discovery", "port_scan", "vuln_scan", "web", "validation")
ACTIVE = (RunStatus.QUEUED.value, RunStatus.RUNNING.value, RunStatus.AWAITING_APPROVAL.value)


@dataclass(frozen=True)
class ScanRequest:
    lab_id: str
    targets: list[str]
    techniques: list[str] = field(default_factory=list)         # [] = everything the user may use
    rate_profile: str = "balanced"


def request(core: Core, actor: Actor, wanted: ScanRequest, *, owner_id: str | None = None, schedule_id: str | None = None,
            resolver: policy.Resolver = policy.dns) -> ScanRow:
    """Check, record and queue a scan. A refusal is recorded too, with its targets (D6). `owner_id`: whose scan it is
    and who gets its findings, when that is not who asks (a supervisor's retest)."""
    scan: ScanRow | None = None
    with core.db.session() as s:
        access = authorize(s, actor, "scans.start", wanted.lab_id)
        techniques = _techniques(access, wanted.techniques)
        decision = policy.check(s, actor, wanted.lab_id, techniques, wanted.targets, resolver=resolver, now=core.clock())
        error = _refusal(s, access, actor, wanted) if decision.allowed else decision.error()
        data = {"targets": list(wanted.targets), "addresses": decision.addresses, "techniques": techniques}
        if error is None:
            scan = ScanRow(lab_id=wanted.lab_id, requested_by=owner_id or actor.id, schedule_id=schedule_id, techniques=techniques,
                           targets_requested=list(decision.resolved), targets_resolved=decision.resolved,
                           rate_profile=wanted.rate_profile, created_at=core.clock())
            s.add(scan)
            s.flush()
            data |= {"scan": scan.id, "rate": wanted.rate_profile}
        else:
            data |= {"reason": str(error)}
        audit.record(core, s, actor, "scan.refused" if error else "scan.requested", wanted.lab_id, **data)
    if error is not None:
        raise error
    enqueue(core, scan.id)
    return scan


def enqueue(core: Core, scan_id: str) -> None:
    try:
        core.queue.send(SCAN, scan_id, queue="scans")
    except Exception as e:
        with core.db.session() as s:
            row = s.get(ScanRow, scan_id)
            row.status, row.error, row.finished_at = RunStatus.FAILED.value, "the task queue is not reachable", core.clock()
        raise Conflict("the task queue is not reachable, try again shortly", "queue_unavailable") from e


def _techniques(access: Access, wanted: Iterable[str]) -> list[str]:
    wanted = list(dict.fromkeys(wanted))
    if unknown := [t for t in wanted if t not in PIPELINE_TECHNIQUES]:
        raise Invalid(f"'{unknown[0]}' is not a scan technique", "invalid_technique")
    return wanted or [t for t in PIPELINE_TECHNIQUES if t in access.techniques()]


def _refusal(s: Session, access: Access, actor: Actor, wanted: ScanRequest) -> ServiceError | None:
    """What the policy does not cover: the rate, and one scan running plus one waiting per student (R13)."""
    if not access.roe.allows_rate(wanted.rate_profile):
        return Invalid(f"the fastest rate allowed in this lab is '{access.roe.rate}'", "rate_not_allowed")
    if not access.is_student:
        return None
    # Use FOR NO KEY UPDATE so concurrent student scan requests serialize without conflicting with FK FOR KEY SHARE.
    s.scalars(select(User.id).where(User.id == actor.id).with_for_update(key_share=True)).one()
    active = s.scalars(select(ScanRow.status).where(ScanRow.requested_by == actor.id, ScanRow.status.in_(ACTIVE))).all()
    if len(active) >= 2 or RunStatus.QUEUED.value in active:
        return TooMany("you already have a scan waiting, let it start first", "scan_limit")
    return None


def visible(s: Session, actor: Actor, scan_id: str, action: str = "results.read") -> tuple[ScanRow, Access]:
    """The scan, when this user may do `action` with it. A student's reach is their own scans."""
    scan = s.get(ScanRow, scan_id)
    if scan is None:
        raise NotFound("no such scan")
    try:
        access = access_to(s, actor, scan.lab_id)
    except NotFound:
        raise NotFound("no such scan") from None
    if access.is_student and scan.requested_by != actor.id:
        raise NotFound("no such scan")
    from . import permissions

    eff = permissions.effective_permissions(s, actor, access.lab)
    if not eff.allows(action):
        raise Forbidden(f"your role does not allow this ({action})")
    return scan, access


def get(core: Core, actor: Actor, scan_id: str) -> tuple[ScanRow, list[StageRunRow]]:
    """The scan with its stages, in order."""
    with core.db.session() as s:
        scan, _ = visible(s, actor, scan_id)
        runs = {r.stage: r for r in s.scalars(select(StageRunRow).where(StageRunRow.scan_id == scan_id))}
        return scan, [runs[name] for name in STAGES if name in runs]


def listing(core: Core, actor: Actor, lab_id: str, *, limit: int = 50, after: str | None = None) -> Page[ScanRow]:
    with core.db.session() as s:
        access = authorize(s, actor, "results.read", lab_id)
        query = select(ScanRow).where(ScanRow.lab_id == lab_id)
        if owner := access.owner_filter(actor):
            query = query.where(ScanRow.requested_by == owner)
        return page(s, query, (ScanRow.created_at, ScanRow.id), limit=limit, after=after)


def cancel(core: Core, actor: Actor, scan_id: str) -> ScanRow:
    """A waiting scan ends now. A running one is told to stop, and its worker kills the scanner."""
    with core.db.session() as s:
        visible(s, actor, scan_id, "scans.cancel")
        scan = s.scalars(select(ScanRow).where(ScanRow.id == scan_id).with_for_update()).one()
        if RunStatus(scan.status).finished:
            raise Conflict("the scan has already ended", "scan_finished")
        scan.cancel_requested = True
        if scan.status != RunStatus.RUNNING.value:
            scan.status, scan.finished_at = RunStatus.CANCELLED.value, core.clock()
            for approval in s.scalars(select(Approval).where(Approval.scan_id == scan_id, Approval.status == "pending")):
                approval.status, approval.decided_at, approval.reason = "expired", core.clock(), "the scan was cancelled"
        audit.record(core, s, actor, "scan.cancelled", scan.lab_id, scan=scan_id, targets=scan.targets_requested)
        return scan


def count_active(s: Session, lab_id: str | None = None) -> int:
    query = select(func.count()).select_from(ScanRow).where(ScanRow.status.in_(ACTIVE))
    return s.scalar(query if lab_id is None else query.where(ScanRow.lab_id == lab_id)) or 0
