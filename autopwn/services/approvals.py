"""Questions to a supervisor: may this intrusive check run on this target? (R3, G16)"""
from __future__ import annotations

from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..db.paging import Page, page
from ..db.tables import AgentSession, Approval, FindingRow, ScanRow, ToolRun
from . import alerts, audit, events, scans
from .access import authorize
from .core import Actor, Core
from .errors import Conflict, NotFound
from .queue import TOOL
from .toolcatalog import get as tool_spec

EXPIRE_AFTER = 7 * 86400.0
PIPELINE = Actor("", "pipeline", "", kind="system")


@dataclass(frozen=True)
class ApprovalView:
    row: Approval
    finding: str


def ask_for_check(core: Core, scan_id: str, fingerprint: str, check: str, target: str) -> bool | None:
    """The answer for one check of one scan: True, False, or None while it is open. Asks the first time."""
    with core.db.session() as s:
        scan = s.get(ScanRow, scan_id)
        finding = s.scalars(select(FindingRow).where(FindingRow.lab_id == scan.lab_id, FindingRow.owner_id == scan.requested_by,
                                                     FindingRow.fingerprint == fingerprint)).one()
        found = s.scalar(select(Approval).where(Approval.scan_id == scan_id, Approval.finding_id == finding.id,
                                                Approval.technique == check))
        if found is not None:
            return None if found.status == "pending" else found.status == "approved"
        if finding.status != "detected" or _settled(core, s, finding.id, check):
            return False                        # proven or decided already: a repeating scan must not repeat the question
        approval = Approval(lab_id=scan.lab_id, scan_id=scan_id, finding_id=finding.id, technique=check, target=target,
                            requested_by=scan.requested_by, created_at=core.clock())
        s.add(approval)
        s.flush()
        alerts.add(core, s, scan.lab_id, "approval_requested", f"{check} on {target} needs an approval: {finding.title}")
        audit.record(core, s, PIPELINE, "approval.requested", scan.lab_id, approval=approval.id, scan=scan_id, check=check, targets=[target])
        lab_id = scan.lab_id
    events.publish(core, lab_id, "approvals.changed")
    return None


def _settled(core: Core, s: Session, finding_id: str, check: str) -> bool:
    """Another scan is asking the same, or was told no in the last days."""
    return s.scalar(select(Approval.id).where(
        Approval.finding_id == finding_id, Approval.technique == check,
        (Approval.status == "pending") | ((Approval.status == "denied") & (Approval.decided_at > core.clock() - EXPIRE_AFTER))).limit(1)) is not None


def listing(core: Core, actor: Actor, lab_id: str, *, status: str | None = None, limit: int = 50, after: str | None = None) -> Page[ApprovalView]:
    with core.db.session() as s:
        authorize(s, actor, "alerts.read", lab_id)                      # the same people: staff, viewers included
        query = select(Approval).where(Approval.lab_id == lab_id)
        found = page(s, query.where(Approval.status == status) if status else query, (Approval.created_at, Approval.id),
                     limit=limit, after=after)
        finding_ids = {a.finding_id for a in found.items if a.finding_id}
        titles = dict(s.execute(select(FindingRow.id, FindingRow.title).where(FindingRow.id.in_(finding_ids))).all()) if finding_ids else {}
        return found.map(lambda a: ApprovalView(a, titles.get(a.finding_id, "")))


def my_approvals(
    core: Core,
    actor: Actor,
    lab_id: str,
    *,
    status: str | None = None,
    limit: int = 50,
    after: str | None = None,
) -> Page[ApprovalView]:
    """Approvals requested by `actor` inside `lab_id`, scoped to `results.read`."""
    with core.db.session() as s:
        authorize(s, actor, "results.read", lab_id)
        query = select(Approval).where(Approval.lab_id == lab_id, Approval.requested_by == actor.id)
        found = page(s, query.where(Approval.status == status) if status else query, (Approval.created_at, Approval.id),
                     limit=limit, after=after)
        finding_ids = {a.finding_id for a in found.items if a.finding_id}
        titles = dict(s.execute(select(FindingRow.id, FindingRow.title).where(FindingRow.id.in_(finding_ids))).all()) if finding_ids else {}
        return found.map(lambda a: ApprovalView(a, titles.get(a.finding_id, "")))


def decide(core: Core, actor: Actor, approval_id: str, approve: bool, reason: str = "") -> Approval:
    """Once the last open question of a scan has its answer, the scan goes on."""
    with core.db.session() as s:
        row = s.scalar(select(Approval).where(Approval.id == approval_id).with_for_update())
        if row is None:
            raise NotFound("no such approval")
        try:
            authorize(s, actor, "approvals.decide", row.lab_id)
        except NotFound:
            raise NotFound("no such approval") from None
        if row.status != "pending":
            raise Conflict(f"this was already {row.status}", "already_decided")
        row.status, row.decided_by, row.decided_at, row.reason = "approved" if approve else "denied", actor.id, core.clock(), reason[:500]
        audit.record(core, s, actor, f"approval.{row.status}", row.lab_id, approval=row.id, check=row.technique, targets=[row.target],
                     reason=row.reason)
        ready = _ready(s, row.scan_id)
        run = _resume_tool_run(core, s, row.tool_run_id, approve) if row.tool_run_id else None
        lab_id = row.lab_id
    _go_on(core, lab_id, ready)
    if run is not None:
        queue, run_id, session_id, owner = run
        final_status = "queued" if queue else "denied"
        if queue is not None:
            try:
                core.queue.send(TOOL, run_id, queue=queue)
            except Exception:
                with core.db.session() as s:
                    tr = s.get(ToolRun, run_id)
                    if tr is not None:
                        tr.status = "failed"
                        tr.error = "queue unavailable"
                        tr.finished_at = core.clock()
                if session_id:
                    from . import agent_sessions
                    agent_sessions.resume_after_run(core, run_id)
                events.publish(core, lab_id, "tool_run.updated", owner=owner, session=session_id,
                               run=run_id, status="failed", error="queue unavailable")
                raise Conflict("the tool queue is not reachable, try again shortly", "queue_unavailable") from None
        elif session_id:
            from . import agent_sessions
            agent_sessions.resume_after_run(core, run_id)
        events.publish(core, lab_id, "tool_run.updated", owner=owner, session=session_id, run=run_id,
                       status=final_status)
    return row


def _resume_tool_run(core: Core, s: Session, run_id: str, approve: bool, *, expired: bool = False):
    """A decided intrusive tool run: approve -> queue it and the task runs again; deny/expire -> skip task."""
    from ..domain import to_dict
    from ..domain.agent_plan import TaskStatus, from_dict_plan, move
    run = s.get(ToolRun, run_id)
    if run is None or run.status != "awaiting_approval":
        return None
    session = (
        s.scalars(select(AgentSession).where(AgentSession.id == run.session_id).with_for_update()).one_or_none()
        if run.session_id else None
    )
    if session is not None and session.plan:
        plan = from_dict_plan(session.plan)
        task = plan.current if plan else None
        if task is not None and task.status is TaskStatus.AWAITING_APPROVAL:
            if approve:
                move(task, TaskStatus.IN_PROGRESS)
            else:
                move(task, TaskStatus.SKIPPED)
                task.note = "approval expired" if expired else "approval denied"
            session.plan, session.plan_rev = to_dict(plan), plan.rev
    spec = tool_spec(run.tool)
    if approve:
        run.status = "queued"
        return (spec.queue if spec else "interactive", run.id, run.session_id, run.owner_id)
    run.status = "cancelled" if expired else "denied"
    run.finished_at = core.clock()
    if expired:
        run.error = "approval expired"
    return (None, run.id, run.session_id, run.owner_id)


def _ready(s: Session, scan_id: str | None) -> list[str]:
    """The scan, when it has no open question left."""
    s.flush()
    if scan_id is None or s.scalar(select(Approval.id).where(Approval.scan_id == scan_id, Approval.status == "pending").limit(1)):
        return []
    return [scan_id]


def _go_on(core: Core, lab_id: str, scan_ids: list[str]) -> None:
    for scan_id in scan_ids:
        scans.enqueue(core, scan_id)
    events.publish(core, lab_id, "approvals.changed")


def expire(core: Core) -> int:
    """Questions nobody answered for a week count as a no. Called by beat."""
    expired_runs: list[tuple[str, str, str | None, str]] = []
    with core.db.session() as s:
        old = s.scalars(select(Approval).where(Approval.status == "pending", Approval.created_at < core.clock() - EXPIRE_AFTER)
                        .with_for_update()).all()
        for row in old:
            row.status, row.decided_at, row.reason = "expired", core.clock(), "nobody answered in time"
            audit.record(core, s, PIPELINE, "approval.expired", row.lab_id, approval=row.id, check=row.technique, targets=[row.target])
            if row.tool_run_id:
                res = _resume_tool_run(core, s, row.tool_run_id, False, expired=True)
                if res is not None:
                    expired_runs.append((row.lab_id, res[1], res[2], res[3]))
        ready = {(row.lab_id, scan_id) for row in old for scan_id in _ready(s, row.scan_id)}
    for lab_id, scan_id in ready:
        _go_on(core, lab_id, [scan_id])
    if expired_runs:
        from . import agent_sessions
        for lab_id, run_id, session_id, owner in expired_runs:
            if session_id:
                agent_sessions.resume_after_run(core, run_id)
            events.publish(core, lab_id, "tool_run.updated", owner=owner, session=session_id, run=run_id, status="cancelled")
    return len(old)
