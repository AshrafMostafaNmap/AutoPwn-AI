"""The plan contract (docs/architecture/04-agent.md section 4.2, R15, N9).

The agent proposes a revision and the user approves it; from then on it is a locked contract — the
agent may only move the current task or note it. A new tool or target is a new revision, which
needs a new approval. Everything here holds the session row's lock, so one writer at a time and
exactly one task active.
"""
from __future__ import annotations

from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..db.tables import AgentSession
from ..domain import from_dict, to_dict
from ..domain.agent_plan import Mode, Plan, PlanError, TaskStatus, agent_update, mode_of, problems, revise, start_next
from . import audit, events, policy
from .access import access_to
from .agent_sessions import cancel_pending_runs, mine_locked, require_writable_session
from .core import Actor, Core
from .errors import Conflict, Invalid
from .queue import AGENT_TURN
from .toolcatalog import klass_map


@dataclass(frozen=True)
class PlanState:
    session_id: str
    plan: Plan | None
    approved_rev: int | None

    @property
    def mode(self) -> Mode:
        return mode_of(self.plan, self.approved_rev)


def _plan_of(row: AgentSession) -> Plan | None:
    return from_dict(Plan, row.plan) if row.plan else None


def _save(row: AgentSession, plan: Plan) -> None:
    row.plan, row.plan_rev = to_dict(plan), plan.rev


def state(core: Core, actor: Actor, session_id: str) -> PlanState:
    with core.db.session() as s:
        row = mine_locked(s, actor, session_id)
        return PlanState(session_id, _plan_of(row), row.approved_rev)


def _refresh_mode(core: Core, s: Session, row: AgentSession) -> Mode:
    """Recompute the mode and, when a task became active, mark the session running."""
    mode = mode_of(_plan_of(row), row.approved_rev)
    row.mode = mode.value
    return mode


def propose(core: Core, actor: Actor, session_id: str, proposal: Plan) -> Plan:
    """The agent offers a revision. Auto-approves only in `cyber_range_auto` when all tasks qualify."""
    from . import permissions

    auto_approved = False
    mode = Mode.PLAN
    current = None
    with core.db.session() as s:
        row = require_writable_session(s, actor, session_id, lock=True)
        access = access_to(s, actor, row.lab_id)
        issues = problems(proposal, klass_map(), access.scope)
        if issues:
            raise Invalid("; ".join(issues), "invalid_plan")
        plan = revise(_plan_of(row), proposal)
        _save(row, plan)
        row.mode = Mode.PLAN.value
        open_tasks = [t for t in plan.tasks if not t.status.closed]
        can_approve = permissions.has_permission(s, actor, "agent.plan_approve", row.lab_id)
        if can_approve and open_tasks and all(policy.should_auto_approve(access, t.klass) for t in open_tasks):
            now = core.clock()
            row.approved_rev, row.plan_approved_at = plan.rev, now
            start_next(plan)
            _save(row, plan)
            mode = _refresh_mode(core, s, row)
            row.last_active_at = now
            auto_approved = True
            current = plan.current
            audit.record(
                core, s, actor, "agent.plan_auto_approved", row.lab_id,
                session=session_id, rev=plan.rev, kind=plan.kind.value,
                autonomy_mode=access.autonomy_mode, auto_approve_intrusive=access.auto_approve_intrusive,
            )
        else:
            audit.record(core, s, actor, "agent.plan_proposed", row.lab_id, session=session_id, rev=plan.rev, kind=plan.kind.value)
        lab_id = row.lab_id
    if auto_approved:
        events.publish(core, lab_id, "plan.approved", owner=actor.id, session=session_id, rev=plan.rev,
                       mode=mode.value, task=current.id if current else None)
    else:
        events.publish(core, lab_id, "plan.proposed", owner=actor.id, session=session_id, rev=plan.rev)
    return plan


def approve(core: Core, actor: Actor, session_id: str, rev: int) -> Plan:
    """The user approves one revision. An old revision is a 409 (the plan moved under them)."""
    from . import permissions

    with core.db.session() as s:
        row = require_writable_session(s, actor, session_id, lock=True)
        permissions.require_permission(s, actor, "agent.plan_approve", row.lab_id)
        plan = _plan_of(row)
        if plan is None:
            raise Conflict("there is no plan to approve", "no_plan")
        if rev != plan.rev:
            raise Conflict(f"the plan has changed (now revision {plan.rev})", "plan_changed")
        if row.approved_rev == rev:
            raise Conflict("this plan revision is already approved", "already_approved")
        row.approved_rev, row.plan_approved_at = plan.rev, core.clock()
        start_next(plan)
        _save(row, plan)
        mode = _refresh_mode(core, s, row)
        row.status, row.last_active_at = "running", core.clock()
        audit.record(core, s, actor, "agent.plan_approved", row.lab_id, session=session_id, rev=plan.rev)
        lab_id, current = row.lab_id, plan.current
    events.publish(core, lab_id, "plan.approved", owner=actor.id, session=session_id, rev=plan.rev, mode=mode.value,
                   task=current.id if current else None)
    events.publish(core, lab_id, "session.updated", owner=actor.id, session=session_id, status="running")
    try:
        core.queue.send(AGENT_TURN, session_id, queue="agent")
    except Exception:
        with core.db.session() as s:
            s.get(AgentSession, session_id).status = "error"
        raise Conflict("the agent is not reachable, try again shortly", "agent_unavailable") from None
    return plan


def reopen(core: Core, actor: Actor, session_id: str) -> PlanState:
    """Back to plan mode, to change an approved plan (the agent proposes the next revision)."""
    now = core.clock()
    with core.db.session() as s:
        row = require_writable_session(s, actor, session_id, lock=True)
        row.approved_rev, row.mode = None, Mode.PLAN.value
        mem = dict(row.memory or {})
        mem["turn_gen"] = int(mem.get("turn_gen", 0)) + 1
        mem["waiting_on"] = []
        row.memory = mem
        cancel_pending_runs(s, session_id, now, reason="plan reopened")
        audit.record(core, s, actor, "agent.plan_reopened", row.lab_id, session=session_id)
        lab_id = row.lab_id
    events.publish(core, lab_id, "mode.changed", owner=actor.id, session=session_id, mode=Mode.PLAN.value)
    return PlanState(session_id, None, None)


def update_task(core: Core, actor: Actor, session_id: str, task_id: str, status: str, note: str = "") -> Plan:
    """The agent closes the current task or notes it; the server then starts the next one."""
    try:
        wanted = TaskStatus(status)
    except ValueError:
        raise Invalid(f"a task is set to {', '.join(s.value for s in TaskStatus if s.closed)}", "invalid_status") from None
    with core.db.session() as s:
        row = require_writable_session(s, actor, session_id, lock=True)
        plan = _plan_of(row)
        if plan is None or row.approved_rev != plan.rev:
            raise Conflict("no approved plan is running", "no_plan")
        try:
            agent_update(plan, task_id, wanted, note)
        except PlanError as e:
            raise Conflict(str(e), e.code) from None
        if plan.current is None:
            start_next(plan)
        _save(row, plan)
        mode = _refresh_mode(core, s, row)
        lab_id, current = row.lab_id, plan.current
    events.publish(core, lab_id, "task.updated", owner=actor.id, session=session_id, task=task_id, status=status,
                   mode=mode.value, current=current.id if current else None)
    return plan


def skip_task(core: Core, actor: Actor, session_id: str, task_id: str) -> Plan:
    """The user skips the current task (F7); the next one starts."""
    with core.db.session() as s:
        row = require_writable_session(s, actor, session_id, lock=True)
        plan = _plan_of(row)
        if plan is None or plan.current is None or plan.current.id != task_id:
            raise Conflict("that task is not the one running", "not_current")
        from ..domain.agent_plan import move
        move(plan.current, TaskStatus.SKIPPED, note="skipped by the operator")
        start_next(plan)
        _save(row, plan)
        mode = _refresh_mode(core, s, row)
        audit.record(core, s, actor, "agent.task_skipped", row.lab_id, session=session_id, task=task_id)
        lab_id, current = row.lab_id, plan.current
    events.publish(core, lab_id, "task.updated", owner=actor.id, session=session_id, task=task_id, status="skipped",
                   mode=mode.value, current=current.id if current else None)
    return plan


def record_result(s: Session, session_id: str, task_ref: str, run_ref: str) -> None:
    """The server links a successful tool_run to its task, so `done` has its proof. Holds the session lock."""
    row = s.scalars(select(AgentSession).where(AgentSession.id == session_id).with_for_update(key_share=True)).one()
    plan = _plan_of(row)
    if plan is None:
        return
    for t in plan.tasks:
        if t.id == task_ref and run_ref not in t.result_refs:
            t.result_refs.append(run_ref)
            _save(row, plan)
            return
