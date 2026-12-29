"""Agent sessions, the plan contract and tool runs (N5 isolation, N9 contract, R15 order, F7)."""
from __future__ import annotations

import threading

import pytest
from sqlalchemy import func, select

from autopwn.db.tables import AgentMessage, AgentSession, AuditEvent, ToolRun
from autopwn.domain.agent_plan import Klass, Mode, Phase, Plan, PlanKind, Task, TaskStatus
from autopwn.services import agent_plans, agent_sessions, tool_runs
from autopwn.services.errors import Conflict, Forbidden, Invalid, NotFound


def NO_DNS(name):
    return []


def session_of(world, who="ana", **kw):
    return agent_sessions.create(world.core, world.actor(who), "web", **kw).id


def a_plan(tool="nuclei", targets=("10.0.0.5",), klass=Klass.TOUCH, max_calls=3, rev=1):
    task = Task("T1", "Check CVEs", klass=klass, tools=[tool], targets=list(targets), max_calls=max_calls)
    return Plan(rev, PlanKind.FULL, "find outdated services", [Phase("Detect", [task])])


def running(world, who="ana", **plan_kw):
    """A session with an approved one-task plan, the task in progress."""
    sid = session_of(world, who)
    proposed = agent_plans.propose(world.core, world.actor(who), sid, a_plan(**plan_kw))
    agent_plans.approve(world.core, world.actor(who), sid, proposed.rev)
    return sid


# ── sessions ──

def test_a_session_belongs_to_its_owner(world):
    sid = session_of(world, "ana")
    assert agent_sessions.get(world.core, world.actor("ana"), sid).row.mode == "plan"
    for who in ("ben", "sam", "sue"):
        with pytest.raises(NotFound):
            agent_sessions.get(world.core, world.actor(who), sid)
    assert [v.row.id for v in [agent_sessions.get(world.core, world.actor("ana"), sid)]] == [sid]


def test_who_may_open_a_session(world):
    with pytest.raises(Forbidden):                                     # viewers have no ai permission / role
        agent_sessions.create(world.core, world.actor("vic"), "web")
    from autopwn.db.tables import LabAccess
    world.change(LabAccess, ("web", "ana"), permissions={"ai": False})
    with pytest.raises(Forbidden) as e:
        agent_sessions.create(world.core, world.actor("ana"), "web")
    assert e.value.code == "not_permitted"


def test_admin_has_agent_chat_superuser(world):
    """Q5 / G93: admin has full superuser access including agent chat (supersedes G88)."""
    sid = agent_sessions.create(world.core, world.actor("root"), "web").id
    assert sid


def test_a_supervisor_keeps_agent_chat(world):
    assert agent_sessions.create(world.core, world.actor("sam"), "web").id


def test_only_an_approved_model_can_be_chosen(world):
    with pytest.raises(Forbidden) as e:
        agent_sessions.create(world.core, world.actor("ana"), "web", model_id="anthropic/claude-sonnet-5-5")
    assert e.value.code == "model_not_approved"
    assert agent_sessions.create(world.core, world.actor("ana"), "web", model_id="").model_id == ""


def test_sending_a_message_wakes_the_agent_once(world):
    sid = session_of(world, "ana")
    agent_sessions.send(world.core, world.actor("ana"), sid, "scan web01")
    assert world.queue.sent == [("autopwn.agent_turn", sid)]
    with world.core.db.session() as s:
        assert [(m.role, m.content) for m in s.scalars(select(AgentMessage))] == [("user", "scan web01")]
        assert s.get(AgentSession, sid).status == "running"
    with pytest.raises(Invalid):
        agent_sessions.send(world.core, world.actor("ana"), session_of(world, "ana"), "  ")


def test_a_message_interrupts_a_running_turn_instead_of_being_refused(world):
    """F3: sending while the agent is working interrupts it — bumps the turn generation (so the watcher
    cancels the old turn), clears what it was waiting on, cancels still-queued runs — and restarts with
    the new message, rather than refusing with Conflict('busy') (live Dec 17: a message couldn't stop it)."""
    sid = session_of(world, "ana")
    agent_sessions.send(world.core, world.actor("ana"), sid, "scan web01")           # status -> running
    with world.core.db.session() as s:                                               # the turn queued a run and waits
        s.add(ToolRun(id="q1", lab_id="web", owner_id="ana", session_id=sid, tool="nmap", args={},
                      klass="touch", status="queued", queue="scans", created_at=world.core.clock()))
        agent_sessions.mark_waiting(s, sid, ["q1"])
    world.queue.sent.clear()
    agent_sessions.send(world.core, world.actor("ana"), sid, "stop, do this instead")  # must not raise
    assert world.queue.sent == [("autopwn.agent_turn", sid)]                          # a fresh turn is woken
    with world.core.db.session() as s:
        row = s.get(AgentSession, sid)
        assert row.status == "running"
        assert (row.memory or {}).get("turn_gen") == 1                                # generation bumped
        assert (row.memory or {}).get("waiting_on") == []                             # no longer waiting on q1
        assert s.get(ToolRun, "q1").status == "cancelled"                             # the queued run was cancelled
        assert "stop, do this instead" in [m.content for m in s.scalars(
            select(AgentMessage).where(AgentMessage.session_id == sid))]


def test_send_interrupt_cancels_awaiting_approval_run_and_expires_approval(world):
    from autopwn.db.tables import Approval

    sid = running(world, "ana", tool="nmap", targets=["10.0.0.5"])
    with world.core.db.session() as s:
        ap = Approval(
            lab_id="web", scan_id=None, technique="validate_finding", target="10.0.0.5",
            requested_by="ana", status="pending", created_at=world.clock.now,
        )
        s.add(ap)
        s.flush()
        tr_w = ToolRun(
            id="tr-int-w", lab_id="web", owner_id="ana", session_id=sid, tool="validate_finding", args={},
            klass="intrusive", queue="tools", status="awaiting_approval", approval_id=ap.id,
            created_at=world.clock.now,
        )
        s.add(tr_w)
        s.flush()
        agent_sessions.mark_waiting(s, sid, ["tr-int-w"])
        ap_id = ap.id

    agent_sessions.send(world.core, world.actor("ana"), sid, "cancel that and check headers")
    with world.core.db.session() as s:
        tr = s.get(ToolRun, "tr-int-w")
        ap = s.get(Approval, ap_id)
        assert tr.status == "cancelled" and tr.finished_at == world.clock.now
        assert ap.status == "expired" and ap.decided_at == world.clock.now


def test_cancel_and_resume(world):
    sid = session_of(world, "ana")
    agent_sessions.send(world.core, world.actor("ana"), sid, "go")
    agent_sessions.cancel(world.core, world.actor("ana"), sid)
    world.queue.sent.clear()
    assert agent_sessions.resume(world.core, world.actor("ana"), sid).status == "running"
    assert world.queue.sent == [("autopwn.agent_turn", sid)]


# ── the plan contract (N9) ──

def test_propose_validates_against_the_catalog_and_the_scope(world):
    sid = session_of(world, "ana")
    with pytest.raises(Invalid) as e:                                  # an out-of-slice target
        agent_plans.propose(world.core, world.actor("ana"), sid, a_plan(targets=["10.0.0.9"]))
    assert e.value.code == "invalid_plan"
    with pytest.raises(Invalid):                                       # an unknown tool
        agent_plans.propose(world.core, world.actor("ana"), sid, a_plan(tool="made_up"))
    plan = agent_plans.propose(world.core, world.actor("ana"), sid, a_plan())
    assert plan.rev == 1 and agent_plans.state(world.core, world.actor("ana"), sid).mode is Mode.PLAN


def test_approve_starts_the_task_and_an_old_revision_is_a_conflict(world):
    sid = session_of(world, "ana")
    agent_plans.propose(world.core, world.actor("ana"), sid, a_plan())
    second = agent_plans.propose(world.core, world.actor("ana"), sid, a_plan(targets=["10.0.0.6"]))
    assert second.rev == 2
    with pytest.raises(Conflict) as e:
        agent_plans.approve(world.core, world.actor("ana"), sid, 1)    # revision 1 is gone
    assert e.value.code == "plan_changed"
    plan = agent_plans.approve(world.core, world.actor("ana"), sid, 2)
    assert plan.current.id == plan.tasks[0].id and plan.current.status is TaskStatus.IN_PROGRESS
    assert agent_plans.state(world.core, world.actor("ana"), sid).mode is Mode.EXECUTE


def test_the_agent_closes_the_current_task_and_the_next_starts(world):
    sid = session_of(world, "ana")
    task2 = Task("T2", "second", klass=Klass.READ, tools=["list_findings"], max_calls=0)
    plan = Plan(1, PlanKind.FULL, "g", [Phase("Detect", [a_plan().tasks[0], task2])])
    agent_plans.propose(world.core, world.actor("ana"), sid, plan)
    approved = agent_plans.approve(world.core, world.actor("ana"), sid, 1)
    first = approved.current.id
    with pytest.raises(Conflict):                                      # a touch task needs a result to be done
        agent_plans.update_task(world.core, world.actor("ana"), sid, first, "done")
    with world.core.db.session() as s:                                 # a successful run gives it one
        agent_plans.record_result(s, sid, first, "tool_run:1")
    nxt = agent_plans.update_task(world.core, world.actor("ana"), sid, first, "done")
    assert nxt.task(first).status is TaskStatus.DONE and nxt.current.id != first


def test_only_the_owner_drives_the_plan(world):
    sid = running(world, "ana")
    for who in ("ben", "sam"):
        with pytest.raises(NotFound):
            agent_plans.reopen(world.core, world.actor(who), sid)
    assert agent_plans.reopen(world.core, world.actor("ana"), sid).mode is Mode.PLAN


def test_approve_enforces_override_guards_double_approve_and_reopen_cancels_runs(world):
    from autopwn.db.tables import Approval
    from autopwn.services import permissions

    sid = session_of(world, "ana")
    agent_plans.propose(world.core, world.actor("ana"), sid, a_plan())
    permissions.set_user_permission(world.core, world.actor("root"), "ana", "agent.plan_approve", effect="deny")
    with pytest.raises(Forbidden):
        agent_plans.approve(world.core, world.actor("ana"), sid, 1)
    permissions.clear_user_permission(world.core, world.actor("root"), "ana", "agent.plan_approve")

    world.queue.sent.clear()
    agent_plans.approve(world.core, world.actor("ana"), sid, 1)
    assert world.queue.sent == [("autopwn.agent_turn", sid)]
    with pytest.raises(Conflict) as e:
        agent_plans.approve(world.core, world.actor("ana"), sid, 1)
    assert e.value.code == "already_approved"
    assert world.queue.sent == [("autopwn.agent_turn", sid)]

    with world.core.db.session() as s:
        ap = Approval(
            lab_id="web", scan_id=None, technique="validate_finding", target="10.0.0.5",
            requested_by="ana", status="pending", created_at=world.clock.now,
        )
        s.add(ap)
        s.flush()
        s.add_all([
            ToolRun(id="tr-rp-q", lab_id="web", owner_id="ana", session_id=sid, tool="nuclei", args={},
                    klass="touch", queue="tools", status="queued", created_at=world.clock.now),
            ToolRun(id="tr-rp-w", lab_id="web", owner_id="ana", session_id=sid, tool="validate_finding", args={},
                    klass="intrusive", queue="tools", status="awaiting_approval", approval_id=ap.id,
                    created_at=world.clock.now),
        ])
        s.flush()
        agent_sessions.mark_waiting(s, sid, ["tr-rp-q", "tr-rp-w"])
        ap_id = ap.id

    agent_plans.reopen(world.core, world.actor("ana"), sid)
    with world.core.db.session() as s:
        sess = s.get(AgentSession, sid)
        assert (sess.memory or {}).get("turn_gen") == 1
        assert (sess.memory or {}).get("waiting_on") == []
        assert s.get(ToolRun, "tr-rp-q").status == "cancelled"
        assert s.get(ToolRun, "tr-rp-w").status == "cancelled"
        assert s.get(ToolRun, "tr-rp-q").finished_at == world.clock.now
        assert s.get(Approval, ap_id).status == "expired"


def test_the_operator_skips_the_current_task(world):
    sid = running(world, "ana")
    from autopwn.services.agent_plans import state
    task_id = state(world.core, world.actor("ana"), sid).plan.current.id
    plan = agent_plans.skip_task(world.core, world.actor("ana"), sid, task_id)
    assert plan.task(task_id).status is TaskStatus.SKIPPED


@pytest.mark.pg
def test_two_writes_at_once_keep_one_task_active(world):
    if world.core.db.engine.dialect.name != "postgresql":
        pytest.skip("needs row locks")
    task2 = Task("T2", "second", klass=Klass.TOUCH, tools=["nuclei"], targets=["10.0.0.6"], max_calls=2)
    plan = Plan(1, PlanKind.FULL, "g", [Phase("Detect", [a_plan().tasks[0], task2])])
    sid = session_of(world, "ana")
    agent_plans.propose(world.core, world.actor("ana"), sid, plan)
    first = agent_plans.approve(world.core, world.actor("ana"), sid, 1).current.id
    with world.core.db.session() as s:
        agent_plans.record_result(s, sid, first, "tool_run:1")

    def close():
        try:
            agent_plans.update_task(world.core, world.actor("ana"), sid, first, "done")
        except Conflict:
            pass
    threads = [threading.Thread(target=close) for _ in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    plan = agent_plans.state(world.core, world.actor("ana"), sid).plan
    assert sum(t.status.active for t in plan.tasks) == 1


# ── tool runs (R15: contract before policy) ──

def test_a_tool_in_the_task_is_queued(world):
    sid = running(world, "ana")
    world.queue.sent.clear()
    run = tool_runs.submit(world.core, world.actor("ana"), sid, "nuclei", {"targets": ["10.0.0.5"]}, resolver=NO_DNS)
    assert run.status == "queued" and run.task_ref == "T1" and run.queue == "tools"
    assert world.queue.sent == [("autopwn.tool", run.id)]


def test_the_contract_is_checked_before_the_policy(world):
    """R15: a tool not in the task is refused as not_in_task, and no row is written, even for an out-of-scope target."""
    sid = running(world, "ana")
    with pytest.raises(Forbidden) as e:
        tool_runs.submit(world.core, world.actor("ana"), sid, "nmap", {"targets": ["8.8.8.8"]}, resolver=NO_DNS)
    assert e.value.code == "not_in_task"
    for args in ({"targets": ["10.0.0.6"]},):                          # right tool, target not in the task
        with pytest.raises(Forbidden) as e:
            tool_runs.submit(world.core, world.actor("ana"), sid, "nuclei", args, resolver=NO_DNS)
        assert e.value.code == "not_in_task"
    with world.core.db.session() as s:
        assert s.scalar(select(func.count()).select_from(ToolRun)) == 0
    assert [e.action for e in world.rows(select(AuditEvent)) if e.action == "agent.tool_refused"]


def test_the_budget_is_enforced(world):
    sid = running(world, "ana", max_calls=2)
    for _ in range(2):
        tool_runs.submit(world.core, world.actor("ana"), sid, "nuclei", {"targets": ["10.0.0.5"]}, resolver=NO_DNS)
    with pytest.raises(Forbidden) as e:
        tool_runs.submit(world.core, world.actor("ana"), sid, "nuclei", {"targets": ["10.0.0.5"]}, resolver=NO_DNS)
    assert "calls" in str(e.value)


def test_read_and_session_tools_are_not_tool_runs(world):
    sid = running(world, "ana")
    for tool in ("list_findings", "propose_plan", "made_up"):
        with pytest.raises(Invalid) as e:
            tool_runs.submit(world.core, world.actor("ana"), sid, tool, {}, resolver=NO_DNS)
        assert e.value.code in ("not_a_tool",)


def test_an_explore_task_lets_the_agent_roam_one_host(world):
    sid = session_of(world, "ana")
    task = Task("T1", "Explore web01", klass=Klass.EXPLORE, tools=["http_request", "traffic_inventory"],
                targets=["10.0.0.5"], max_calls=60)
    agent_plans.propose(world.core, world.actor("ana"), sid, Plan(1, PlanKind.RECON, "map web01", [Phase("Recon", [task])]))
    agent_plans.approve(world.core, world.actor("ana"), sid, 1)
    # any declared tool on the host is fine, call after call, without a new approval (respecting R13 active limit = 2)
    for _ in range(3):
        tr = tool_runs.submit(world.core, world.actor("ana"), sid, "http_request", {"targets": ["10.0.0.5"], "path": "/"}, resolver=NO_DNS)
        world.change(ToolRun, tr.id, status="completed")
    with pytest.raises(Forbidden):                                     # another host needs a new task
        tool_runs.submit(world.core, world.actor("ana"), sid, "http_request", {"targets": ["10.0.0.6"]}, resolver=NO_DNS)
    with pytest.raises(Forbidden):                                     # a tool not in the set
        tool_runs.submit(world.core, world.actor("ana"), sid, "nuclei", {"targets": ["10.0.0.5"]}, resolver=NO_DNS)


def test_tool_runs_and_flows_are_the_owners_own(world):
    sid = running(world, "ana")
    run = tool_runs.submit(world.core, world.actor("ana"), sid, "nuclei", {"targets": ["10.0.0.5"]}, resolver=NO_DNS)
    assert tool_runs.visible(world.core, world.actor("ana"), run.id).id == run.id
    assert [r.id for r in tool_runs.listing(world.core, world.actor("ana"), sid).items] == [run.id]
    for who in ("ben", "sam"):
        with pytest.raises(NotFound):
            tool_runs.visible(world.core, world.actor(who), run.id)
        with pytest.raises(NotFound):
            tool_runs.listing(world.core, world.actor(who), sid)
        with pytest.raises(NotFound):
            tool_runs.flows(world.core, world.actor(who), sid)


def test_even_an_admin_cannot_read_another_users_agent_objects(world):
    """isolation.json: agent sessions, tool runs and flows are the owner's alone (no staff exception)."""
    sid = running(world, "ana")
    run = tool_runs.submit(world.core, world.actor("ana"), sid, "nuclei", {"targets": ["10.0.0.5"]}, resolver=NO_DNS)
    for who in ("root", "sam"):
        with pytest.raises(NotFound):
            agent_sessions.get(world.core, world.actor(who), sid)
        with pytest.raises(NotFound):
            tool_runs.visible(world.core, world.actor(who), run.id)
        with pytest.raises(NotFound):
            tool_runs.flows(world.core, world.actor(who), sid)
        with pytest.raises(NotFound):
            agent_plans.reopen(world.core, world.actor(who), sid)


def test_state_block_reads_coverage_once(world, monkeypatch):
    """The state block is built every model call, so a doubled coverage query is a per-step cost."""
    from autopwn.agent import state
    from autopwn.services import assets
    sid = running(world, "ana")
    calls = {"n": 0}
    real = assets.coverage

    def spy(*a, **k):
        calls["n"] += 1
        return real(*a, **k)
    monkeypatch.setattr(state.assets, "coverage", spy)
    with world.core.db.session() as s:
        session = s.get(AgentSession, sid)
        s.expunge(session)
    text = state.block(world.core, world.actor("ana"), session, state.Budget(1000, 10, 5))
    assert "Lab so far" in text and calls["n"] == 1


def test_state_block_shows_recent_tool_runs_with_their_errors(world):
    """The model must see what it just ran and why it failed, or it repeats the same call (live, Dec 17)."""
    from autopwn.agent import state
    sid = running(world, "ana")
    with world.core.db.session() as s:
        s.add(ToolRun(lab_id="web", owner_id="ana", session_id=sid, tool="browser_session",
                      args={"action": "navigate", "url": "http://10.0.0.5/", "_resolved": ["10.0.0.5"]}, klass="touch",
                      queue="browser", status="failed",
                      error="TimeoutError: Page.goto timed out — the target may be unreachable",
                      created_at=1.0, finished_at=2.0))
        session = s.get(AgentSession, sid)
        s.expunge(session)
    text = state.block(world.core, world.actor("ana"), session, state.Budget(1000, 10, 5))
    assert "Recent actions" in text
    assert "browser_session" in text
    assert "failed" in text and "unreachable" in text  # the outcome and the error reach the model


def test_approve_wakes_agent_immediately(world):
    from autopwn.db.tables import EventRow
    sid = session_of(world, "ana")
    agent_plans.propose(world.core, world.actor("ana"), sid, a_plan())
    world.queue.sent.clear()
    agent_plans.approve(world.core, world.actor("ana"), sid, 1)
    with world.core.db.session() as s:
        assert s.get(AgentSession, sid).status == "running"
    assert ("autopwn.agent_turn", sid) in world.queue.sent
    updated = world.rows(select(EventRow).where(EventRow.kind == "session.updated"))
    assert updated and updated[-1].data["session"] == sid and updated[-1].data["status"] == "running"


def test_revoked_removed_or_demoted_users_cannot_mutate_old_sessions(world):
    from autopwn.db.tables import LabAccess, User
    # Case 1: student with ai=False after session was created
    sid_ai = session_of(world, "ana")
    agent_plans.propose(world.core, world.actor("ana"), sid_ai, a_plan())
    world.change(LabAccess, ("web", "ana"), permissions={"ai": False})
    for fn in (
        lambda: agent_sessions.send(world.core, world.actor("ana"), sid_ai, "hello"),
        lambda: agent_sessions.resume(world.core, world.actor("ana"), sid_ai),
        lambda: agent_sessions.set_model(world.core, world.actor("ana"), sid_ai, ""),
        lambda: agent_plans.approve(world.core, world.actor("ana"), sid_ai, 1),
        lambda: agent_plans.reopen(world.core, world.actor("ana"), sid_ai),
    ):
        with pytest.raises(Forbidden) as e:
            fn()
        assert e.value.code == "not_permitted"
    world.change(LabAccess, ("web", "ana"), permissions={"ai": True})

    # Case 2: student removed from the lab (Q4: own historical session -> 403 lab_access_revoked)
    sid_rm = running(world, "ana")
    agent_sessions.cancel(world.core, world.actor("ana"), sid_rm)
    task_id = agent_plans.state(world.core, world.actor("ana"), sid_rm).plan.current.id
    with world.core.db.session() as s:
        s.delete(s.get(LabAccess, ("web", "ana")))
    for fn in (
        lambda: agent_sessions.send(world.core, world.actor("ana"), sid_rm, "hello"),
        lambda: agent_sessions.resume(world.core, world.actor("ana"), sid_rm),
        lambda: agent_plans.reopen(world.core, world.actor("ana"), sid_rm),
        lambda: agent_plans.skip_task(world.core, world.actor("ana"), sid_rm, task_id),
    ):
        with pytest.raises(Forbidden) as exc_rm:
            fn()
        assert exc_rm.value.code == "lab_access_revoked"

    # Case 3: supervisor demoted to viewer (per-lab and global)
    sid_dem = running(world, "sam")
    agent_sessions.cancel(world.core, world.actor("sam"), sid_dem)
    task_id_sam = agent_plans.state(world.core, world.actor("sam"), sid_dem).plan.current.id
    world.change(LabAccess, ("web", "sam"), access="viewer")
    world.change(User, "sam", role="viewer")
    sam_viewer = world.actor("sam")
    from dataclasses import replace
    sam_viewer = replace(sam_viewer, role="viewer")
    for fn in (
        lambda: agent_sessions.send(world.core, sam_viewer, sid_dem, "hello"),
        lambda: agent_sessions.resume(world.core, sam_viewer, sid_dem),
        lambda: agent_plans.reopen(world.core, sam_viewer, sid_dem),
        lambda: agent_plans.skip_task(world.core, sam_viewer, sid_dem, task_id_sam),
    ):
        with pytest.raises(Forbidden):
            fn()


def test_cancel_bumps_turn_gen_clears_waiting_and_cancels_pending_runs_and_approvals(world):
    from autopwn.db.tables import AgentSession, Approval

    sid = running(world, "ana", tool="nmap", targets=["10.0.0.5"])
    with world.core.db.session() as s:
        ap = Approval(
            lab_id="web", scan_id=None, technique="validate_finding", target="10.0.0.5",
            requested_by="ana", status="pending", created_at=world.clock.now,
        )
        s.add(ap)
        s.flush()
        tr_q = ToolRun(
            id="tr-q", lab_id="web", owner_id="ana", session_id=sid, tool="nmap", args={},
            klass="touch", queue="tools", status="queued", created_at=world.clock.now,
        )
        tr_w = ToolRun(
            id="tr-w", lab_id="web", owner_id="ana", session_id=sid, tool="validate_finding", args={},
            klass="intrusive", queue="tools", status="awaiting_approval", approval_id=ap.id,
            created_at=world.clock.now,
        )
        s.add_all([tr_q, tr_w])
        s.flush()
        agent_sessions.mark_waiting(s, sid, ["tr-q", "tr-w"])
        ap_id = ap.id

    agent_sessions.cancel(world.core, world.actor("ana"), sid)
    with world.core.db.session() as s:
        sess = s.get(AgentSession, sid)
        assert sess.status == "idle"
        assert (sess.memory or {}).get("turn_gen") == 1
        assert (sess.memory or {}).get("waiting_on") == []
        assert s.get(ToolRun, "tr-q").status == "cancelled"
        assert s.get(ToolRun, "tr-w").status == "cancelled"
        assert s.get(Approval, ap_id).status == "expired"


def test_resume_stranded_pauses_stale_running_session_with_no_live_runs(world):
    from autopwn.db.tables import AgentSession

    sid = agent_sessions.create(world.core, world.actor("ana"), "web").id
    with world.core.db.session() as s:
        row = s.get(AgentSession, sid)
        row.status = "running"
        row.last_active_at = world.clock.now - 1000
    assert agent_sessions.resume_stranded(world.core) == 1
    with world.core.db.session() as s:
        assert s.get(AgentSession, sid).status == "paused"


# ── image upload CDR & persistent message attachments ──

_MIN_PNG = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x02\x00\x00\x00\x02\x08\x02\x00\x00\x00" + b"\x00" * 16
_MIN_JPEG = b"\xff\xd8\xff\xc0\x00\x0b\x08\x00\x02\x00\x02\x01\x01\x11\x00\xff\xd9"
_MIN_WEBP_VP8X = b"RIFF\x1a\x00\x00\x00WEBPVP8X\x0a\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x01\x00\x00"


def test_sanitize_image_rejects_svg_html_xml_gif_eps_tiff_and_oversize():
    bad_payloads = [
        b"",
        b"<svg xmlns='http://www.w3.org/2000/svg'><script>alert(1)</script></svg>",
        b"<!DOCTYPE html><html><body>hi</body></html>",
        b"<?xml version='1.0'?><svg/>",
        b"GIF89a\x01\x00\x01\x00\x80\x00\x00\x00\x00\x00\xff\xff\xff!",
        b"%!PS-Adobe-3.0 EPSF-3.0",
        b"II*\x00\x08\x00\x00\x00",
        b"MM\x00*\x00\x00\x00\x08",
    ]
    for payload in bad_payloads:
        with pytest.raises(Invalid):
            agent_sessions.sanitize_image(payload, reencoder=lambda raw, mime: (raw, 1, 1))
    with pytest.raises(Invalid) as too_big:
        agent_sessions.sanitize_image(b"\x89PNG\r\n\x1a\n" + b"\x00" * (agent_sessions.MAX_UPLOAD_BYTES + 1),
                                      reencoder=lambda raw, mime: (raw, 1, 1))
    assert too_big.value.code == "image_too_large"


def test_sanitize_image_rejects_decompression_bomb_headers_without_pillow():
    import struct

    png_bomb = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR" + struct.pack(">II", 5000, 5000) + b"\x08\x02\x00\x00\x00"
    jpeg_bomb = b"\xff\xd8\xff\xc0\x00\x0b\x08" + struct.pack(">HH", 5000, 5000) + b"\x01\x01\x11\x00\xff\xd9"
    # VP8X stores width-1 and height-1 as 24-bit little-endian values
    webp_bomb = (
        b"RIFF\x1a\x00\x00\x00WEBPVP8X\x0a\x00\x00\x00\x00\x00\x00\x00"
        + (4999).to_bytes(3, "little")
        + (4999).to_bytes(3, "little")
    )
    called = False

    def should_not_run(raw, mime):
        nonlocal called
        called = True
        return raw, 1, 1

    for bomb in (png_bomb, jpeg_bomb, webp_bomb):
        with pytest.raises(Invalid) as exc:
            agent_sessions.sanitize_image(bomb, reencoder=should_not_run)
        assert exc.value.code == "image_too_large"
    assert called is False


def test_sanitize_image_missing_pillow_raises_clear_invalid(monkeypatch):
    import builtins

    real_import = builtins.__import__

    def no_pil(name, *args, **kwargs):
        if name == "PIL" or name.startswith("PIL."):
            raise ImportError("No module named 'PIL'")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", no_pil)
    with pytest.raises(Invalid) as exc:
        agent_sessions.sanitize_image(_MIN_PNG)
    assert exc.value.code == "cdr_unavailable"


def test_sanitize_image_reencodes_and_sanitizes_name():
    clean, mime, w, h = agent_sessions.sanitize_image(
        _MIN_PNG + b"<script>polyglot</script>",
        reencoder=lambda _raw, _mime: (_MIN_PNG, 2, 2),
    )
    assert clean == _MIN_PNG and mime == "image/png" and (w, h) == (2, 2)
    with pytest.raises(Invalid):
        agent_sessions.sanitize_image(_MIN_PNG, reencoder=lambda _raw, _mime: (_MIN_JPEG, 2, 2))
    assert agent_sessions.sanitize_attachment_name("../../etc/passwd.png", "image/png") == "passwd.png"
    assert agent_sessions.sanitize_attachment_name(r"C:\Users\me\shot.jpg", "image/jpeg") == "shot.jpg"
    assert agent_sessions.sanitize_attachment_name("", "image/webp") == "image.webp"
    long_name = agent_sessions.sanitize_attachment_name("a" * 200 + ".png", "image/png")
    assert len(long_name) <= 120 and long_name.endswith(".png")
    assert "/" not in long_name and "\\" not in long_name


def test_sanitize_image_pillow_cdr_strips_metadata_and_polyglot():
    io = pytest.importorskip("io")
    image_mod = pytest.importorskip("PIL.Image")

    img = image_mod.new("RGB", (8, 8), color=(10, 20, 30))
    exif = img.getexif()
    exif[0x010E] = "GPS-SECRET-DESCRIPTION"
    buf = io.BytesIO()
    img.save(buf, format="JPEG", exif=exif, comment=b"SECRET-COMMENT")
    raw_polyglot = buf.getvalue() + b"<!-- trailing polyglot -->"

    clean, mime, w, h = agent_sessions.sanitize_image(raw_polyglot)
    assert mime == "image/jpeg" and (w, h) == (8, 8)
    assert b"GPS-SECRET-DESCRIPTION" not in clean
    assert b"SECRET-COMMENT" not in clean
    assert b"trailing polyglot" not in clean
    with image_mod.open(io.BytesIO(clean)) as reopened:
        assert not reopened.getexif()


def test_upload_and_send_attachments_survive_memory_cap_eviction(world):
    sid = session_of(world, "ana")
    stub = lambda _raw, _mime: (_MIN_PNG, 2, 2)  # noqa: E731

    # Viewer and foreign user cannot upload (404 avoids revealing session existence)
    for other in ("vic", "ben"):
        with pytest.raises(NotFound):
            agent_sessions.upload_attachment(world.core, world.actor(other), sid, _MIN_PNG, "a.png", reencoder=stub)
    # Owner without ai permission is refused with Forbidden
    from autopwn.db.tables import LabAccess
    world.change(LabAccess, ("web", "ana"), permissions={"ai": False})
    with pytest.raises(Forbidden) as ai_off:
        agent_sessions.upload_attachment(world.core, world.actor("ana"), sid, _MIN_PNG, "a.png", reencoder=stub)
    assert ai_off.value.code == "not_permitted"
    world.change(LabAccess, ("web", "ana"), permissions={"ai": True})

    meta = agent_sessions.upload_attachment(world.core, world.actor("ana"), sid, _MIN_PNG, "../../shot.png", reencoder=stub)
    assert meta["mime"] == "image/png" and meta["name"] == "shot.png"
    assert meta["width"] == 2 and meta["height"] == 2 and meta["size"] == len(_MIN_PNG)
    sha = meta["sha256"]

    # Reject > 4 attachments per message
    too_many = [{**meta, "alt": f"img {i}"} for i in range(5)]
    with pytest.raises(Invalid) as exc:
        agent_sessions.send(world.core, world.actor("ana"), sid, "check these", attachments=too_many)
    assert exc.value.code == "too_many_attachments"

    # Reject foreign session's SHA
    other_sid = session_of(world, "ben")
    other_meta = agent_sessions.upload_attachment(world.core, world.actor("ben"), other_sid, _MIN_JPEG, "b.jpg",
                                                  reencoder=lambda _r, _m: (_MIN_JPEG, 2, 2))
    with pytest.raises(NotFound):
        agent_sessions.send(world.core, world.actor("ana"), sid, "steal", attachments=[{**other_meta, "alt": ""}])

    # Reject non-image artifact SHA recorded in session memory
    txt_sha = world.core.files.put(b"plain text artifact")
    with world.core.db.session() as s:
        agent_sessions.record_artifact(s, sid, txt_sha)
    with pytest.raises(Invalid):
        agent_sessions.send(world.core, world.actor("ana"), sid, "spoof", attachments=[
            {"sha256": txt_sha, "mime": "image/png", "size": 19, "width": 1, "height": 1, "name": "x.png", "alt": ""},
        ])

    # Wave 1A note #5: client-spoofed width/height are overwritten by real probed dimensions from blob.
    agent_sessions.send(world.core, world.actor("ana"), sid, "inspect spoofed dims",
                        attachments=[{**meta, "width": 123, "height": 456, "alt": "dims check"}])
    with world.core.db.session() as s:
        last_msg = s.scalars(select(AgentMessage).where(AgentMessage.session_id == sid).order_by(AgentMessage.id.desc())).first()
        assert last_msg.attachments[0]["width"] == 2 and last_msg.attachments[0]["height"] == 2
        s.delete(last_msg)

    # Persist valid attachment on message
    agent_sessions.send(world.core, world.actor("ana"), sid, "inspect this screenshot",
                        attachments=[{**meta, "alt": "login form"}])
    with world.core.db.session() as s:
        msgs = s.scalars(select(AgentMessage).where(AgentMessage.session_id == sid)).all()
        assert len(msgs) == 1 and msgs[0].attachments == [{**meta, "alt": "login form"}]

    # Evict image SHA from session.memory["artifacts"] with > MEMORY_CAP later artifacts
    with world.core.db.session() as s:
        for i in range(agent_sessions.MEMORY_CAP + 20):
            agent_sessions.record_artifact(s, sid, world.core.files.put(f"later-{i}".encode()))
        mem_refs = (s.get(AgentSession, sid).memory or {}).get("artifacts", [])
        assert sha not in mem_refs

    # Message attachment join keeps older image permanently authorized!
    assert agent_sessions.artifact_allowed(world.core, world.actor("ana"), sid, sha) is True
    data, mime = agent_sessions.read_image_artifact(world.core, world.actor("ana"), sid, sha)
    assert data == _MIN_PNG and mime == "image/png"
    with pytest.raises(NotFound):
        agent_sessions.artifact_allowed(world.core, world.actor("ben"), sid, sha)
    with pytest.raises(NotFound):
        agent_sessions.read_image_artifact(world.core, world.actor("ben"), sid, sha)


def test_delete_waiting_user_session_allowed_unless_live_run_exists(world):
    # waiting_user without any live tool run can be deleted cleanly
    sid_ok = session_of(world, "ana")
    with world.core.db.session() as s:
        s.get(AgentSession, sid_ok).status = "waiting_user"
    agent_sessions.delete_session(world.core, world.actor("ana"), sid_ok)
    with world.core.db.session() as s:
        assert s.get(AgentSession, sid_ok) is None

    # waiting_user with a live (queued/running/awaiting_approval) tool run stays 409
    sid_live = session_of(world, "ana")
    with world.core.db.session() as s:
        s.get(AgentSession, sid_live).status = "waiting_user"
        s.add(ToolRun(
            id="live-wait-1", lab_id="web", owner_id="ana", session_id=sid_live,
            tool="nmap", args={}, klass="touch", queue="tools", status="queued",
            created_at=world.core.clock(),
        ))
    with pytest.raises(Conflict) as exc_wait:
        agent_sessions.delete_session(world.core, world.actor("ana"), sid_live)
    assert exc_wait.value.code == "session_active"

    # running session without a live tool run stays 409
    sid_run = session_of(world, "ana")
    with world.core.db.session() as s:
        s.get(AgentSession, sid_run).status = "running"
    with pytest.raises(Conflict) as exc_run:
        agent_sessions.delete_session(world.core, world.actor("ana"), sid_run)
    assert exc_run.value.code == "session_active"


def test_wake_and_lab_of_guard_concurrently_deleted_session(world):
    from autopwn.agent import deps as agent_deps

    class BrokenQueue:
        def send(self, *args, **kwargs):
            raise RuntimeError("broker down")

    orig_queue = world.core.queue
    object.__setattr__(world.core, "queue", BrokenQueue())
    try:
        with pytest.raises(Conflict) as exc:
            agent_sessions._wake(world.core, "deleted-sid", "web", "ana")
        assert exc.value.code == "agent_unavailable"
    finally:
        object.__setattr__(world.core, "queue", orig_queue)

    assert agent_deps.lab_of(world.core, "deleted-sid") == ""
    assert agent_deps.set_status(world.core, world.actor("ana"), "deleted-sid", "waiting_user") == "waiting_user"
    agent_deps.ask_user(world.core, world.actor("ana"), "deleted-sid", {"question": "still there?"})


def test_completed_wait_runs_recorded_consumed_and_cleared_on_interrupt_or_cancel(world):
    from autopwn.services import compaction

    sid = running(world, "ana", tool="nmap", targets=["10.0.0.5"])
    run = tool_runs.submit(world.core, world.actor("ana"), sid, "nmap", {"targets": ["10.0.0.5"]})
    with world.core.db.session() as s:
        agent_sessions.mark_waiting(s, sid, [run.id])
        s.get(AgentSession, sid).status = "waiting_user"
        s.get(ToolRun, run.id).status = "completed"
    agent_sessions.resume_after_run(world.core, run.id)
    with world.core.db.session() as s:
        mem = s.get(AgentSession, sid).memory or {}
        assert mem.get("completed_wait_runs") == [run.id]
        assert agent_sessions.consume_completed_wait_runs(s, sid) == [run.id]
        assert agent_sessions.consume_completed_wait_runs(s, sid) == []

    # Interrupt via send() clears stale completed_wait_runs
    with world.core.db.session() as s:
        sess = s.get(AgentSession, sid)
        sess.memory = {**(sess.memory or {}), "completed_wait_runs": ["stale-run-1"]}
        sess.status = "running"
    agent_sessions.send(world.core, world.actor("ana"), sid, "new direction")
    with world.core.db.session() as s:
        assert (s.get(AgentSession, sid).memory or {}).get("completed_wait_runs") == []

    # cancel() also clears stale completed_wait_runs
    with world.core.db.session() as s:
        sess = s.get(AgentSession, sid)
        sess.memory = {**(sess.memory or {}), "completed_wait_runs": ["stale-run-2"]}
    agent_sessions.cancel(world.core, world.actor("ana"), sid)
    with world.core.db.session() as s:
        assert (s.get(AgentSession, sid).memory or {}).get("completed_wait_runs") == []

    # Deterministic compaction strips TOOL_OUTPUT tags and skips noisy not-found loops
    from autopwn.llm import Message

    digest = compaction.deterministic_summary("", [
        Message("tool", '<<<TOOL_OUTPUT id=1 tool=tool_status trust=untrusted>>> {"error": "no such tool run", "code": "not_found"} <<<END_TOOL_OUTPUT id=1>>>'),
        Message("tool", '<<<TOOL_OUTPUT id=2 tool=browser_session trust=untrusted>>> {"title": "Router Login", "status": 200} <<<END_TOOL_OUTPUT id=2>>>'),
    ])
    assert "no such tool run" not in digest
    assert "TOOL_OUTPUT" not in digest
    assert "Router Login" in digest
