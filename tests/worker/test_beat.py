"""What happens every minute, and scans whose worker died (T8.1, T8.3)."""
from __future__ import annotations

import pytest
from sqlalchemy import select

from autopwn.db.tables import EventRow, ScanRow
from autopwn.services import events, scans, schedules, system
from autopwn.services.scans import ScanRequest
from autopwn.worker import beat


@pytest.fixture
def scan_id(world):
    made = scans.request(world.core, world.actor("sam"), ScanRequest("web", ["web.lab"]))
    world.queue.sent.clear()
    return made.id


def test_a_minute_runs_every_job(world):
    schedules.create(world.core, world.actor("sam"), "web", {"targets": ["web.lab"], "kind": "hours", "every_hours": 1})
    assert set(beat.tick(world.core).values()) == {0}
    world.clock.now += 3600
    assert beat.tick(world.core)["run_due"] == 1 and "beat" in system.stats(world.core, world.actor("root")).services


def test_one_broken_job_does_not_stop_the_others(world, monkeypatch):
    def broken(core):
        raise RuntimeError
    monkeypatch.setattr(beat, "JOBS", (broken, *beat.JOBS))
    assert len(beat.tick(world.core)) == len(beat.JOBS) - 1


def test_a_scan_whose_worker_died_goes_back_to_the_queue_once(world, scan_id):
    world.change(ScanRow, scan_id, status="running", started_at=world.clock.now)
    assert beat.restart_lost(world.core) == 0                           # it has only just started
    world.clock.now += 301
    world.core.redis.set(f"autopwn:scan:{scan_id}", "1")                # its worker is alive
    assert beat.restart_lost(world.core) == 0
    world.core.redis.delete(f"autopwn:scan:{scan_id}")
    assert beat.restart_lost(world.core) == 1 and beat.restart_lost(world.core) == 0
    assert world.queue.sent == [("autopwn.scan", scan_id)]


@pytest.mark.parametrize("status,sent", [("queued", 1), ("awaiting_approval", 0), ("completed", 0)])
def test_only_work_that_should_go_on_is_restarted(world, scan_id, status, sent):
    world.change(ScanRow, scan_id, status=status)
    world.clock.now += 301
    assert beat.restart_lost(world.core) == sent


def test_a_stranded_waiting_session_is_woken_by_the_backstop(world):
    """If a run's wake was missed (race or crash), beat wakes a waiting session whose runs have all finished."""
    from autopwn.db.tables import AgentSession, ToolRun
    from autopwn.services import agent_sessions
    sid = agent_sessions.create(world.core, world.actor("ana"), "web").id
    with world.core.db.session() as s:
        s.add(ToolRun(id="r1", lab_id="web", owner_id=world.actor("ana").id, session_id=sid,
                      tool="nmap", args={}, klass="touch", status="completed", queue="scans", created_at=world.core.clock()))
        agent_sessions.mark_waiting(s, sid, ["r1"])
        s.get(AgentSession, sid).status = "waiting_user"
    world.queue.sent.clear()
    assert beat.resume_stranded(world.core) == 1
    with world.core.db.session() as s:
        row = s.get(AgentSession, sid)
        assert row.status == "running" and not (row.memory or {}).get("waiting_on")
    assert any(t[0] == "autopwn.agent_turn" and t[1] == sid for t in world.queue.sent)


def test_a_waiting_session_with_a_still_running_run_is_left_alone(world):
    from autopwn.db.tables import AgentSession, ToolRun
    from autopwn.services import agent_sessions
    sid = agent_sessions.create(world.core, world.actor("ana"), "web").id
    with world.core.db.session() as s:
        s.add(ToolRun(id="r2", lab_id="web", owner_id=world.actor("ana").id, session_id=sid,
                      tool="nmap", args={}, klass="touch", status="running", queue="scans", created_at=world.core.clock()))
        agent_sessions.mark_waiting(s, sid, ["r2"])
        s.get(AgentSession, sid).status = "waiting_user"
    assert beat.resume_stranded(world.core) == 0
    with world.core.db.session() as s:
        assert s.get(AgentSession, sid).status == "waiting_user"


def test_a_session_waiting_on_a_user_answer_is_never_woken(world):
    """`_ask`/`_ask_user` set waiting_user with no `waiting_on`: the backstop must leave it asleep for the user."""
    from autopwn.db.tables import AgentSession
    from autopwn.services import agent_sessions
    sid = agent_sessions.create(world.core, world.actor("ana"), "web").id
    with world.core.db.session() as s:
        s.get(AgentSession, sid).status = "waiting_user"        # no waiting_on at all
    world.queue.sent.clear()
    assert beat.resume_stranded(world.core) == 0
    with world.core.db.session() as s:
        assert s.get(AgentSession, sid).status == "waiting_user"
    assert not any(t[0] == "autopwn.agent_turn" for t in world.queue.sent)


def test_a_user_paused_session_with_no_awaited_run_is_never_woken(world):
    """A user pressed pause (there is a /resume endpoint): the backstop must not resume it behind their back."""
    from autopwn.db.tables import AgentSession
    from autopwn.services import agent_sessions
    sid = agent_sessions.create(world.core, world.actor("ana"), "web").id
    with world.core.db.session() as s:
        s.get(AgentSession, sid).status = "paused"
    assert beat.resume_stranded(world.core) == 0
    with world.core.db.session() as s:
        assert s.get(AgentSession, sid).status == "paused"


def test_resume_after_run_ignores_a_run_the_session_never_awaited(world):
    """A finished run that was not in `waiting_on` must not wake the session (it may be waiting on the user)."""
    from autopwn.db.tables import AgentSession, ToolRun
    from autopwn.services import agent_sessions
    sid = agent_sessions.create(world.core, world.actor("ana"), "web").id
    with world.core.db.session() as s:
        s.add(ToolRun(id="r9", lab_id="web", owner_id=world.actor("ana").id, session_id=sid,
                      tool="nmap", args={}, klass="touch", status="completed", queue="scans", created_at=world.core.clock()))
        s.get(AgentSession, sid).status = "waiting_user"        # waiting on the user, not on r9
    world.queue.sent.clear()
    agent_sessions.resume_after_run(world.core, "r9")
    with world.core.db.session() as s:
        assert s.get(AgentSession, sid).status == "waiting_user"
    assert not any(t[0] == "autopwn.agent_turn" for t in world.queue.sent)


def test_old_events_are_forgotten(world):
    events.publish(world.core, "web", "x")
    world.clock.now += 8 * 86400
    events.publish(world.core, "web", "y")
    assert beat.forget_old_events(world.core) == 1 and world.rows(select(EventRow.kind)) == ["y"]


def test_recover_stale_tool_runs_fails_stuck_run_and_wakes_session(world):
    from autopwn.db.tables import AgentSession, ToolRun
    from autopwn.services import agent_sessions

    sid = agent_sessions.create(world.core, world.actor("ana"), "web").id
    with world.core.db.session() as s:
        s.add(ToolRun(
            id="stuck-1", lab_id="web", owner_id=world.actor("ana").id, session_id=sid,
            tool="nmap", args={}, klass="touch", status="running", queue="tools",
            created_at=world.clock.now - 2000, started_at=world.clock.now - 1900,
        ))
        agent_sessions.mark_waiting(s, sid, ["stuck-1"])
        s.get(AgentSession, sid).status = "waiting_user"
    world.queue.sent.clear()
    assert beat.recover_stale_tool_runs(world.core) == 1
    with world.core.db.session() as s:
        tr = s.get(ToolRun, "stuck-1")
        assert tr.status == "failed" and "stale" in tr.error.lower()
        sess = s.get(AgentSession, sid)
        assert sess.status == "running" and not (sess.memory or {}).get("waiting_on")
    assert beat.recover_stale_tool_runs in beat.JOBS


def test_recover_orphaned_queued_tool_runs_requeues_once_and_fails_at_600s(world):
    from autopwn.db.tables import AgentSession, ToolRun
    from autopwn.services import agent_sessions

    sid = agent_sessions.create(world.core, world.actor("ana"), "web").id
    with world.core.db.session() as s:
        s.add(ToolRun(
            id="q-fresh", lab_id="web", owner_id="ana", session_id=sid,
            tool="nmap", args={}, klass="touch", status="queued", queue="tools",
            created_at=world.clock.now - 30,
        ))
        s.add(ToolRun(
            id="q-mid", lab_id="web", owner_id="ana", session_id=sid,
            tool="browser_session", args={"action": "navigate"}, klass="touch", status="queued", queue="browser",
            created_at=world.clock.now - 150,
        ))
        s.add(ToolRun(
            id="q-dead", lab_id="web", owner_id="ana", session_id=sid,
            tool="nmap", args={}, klass="touch", status="queued", queue="tools",
            created_at=world.clock.now - 650,
        ))
        agent_sessions.mark_waiting(s, sid, ["q-dead"])
        s.get(AgentSession, sid).status = "waiting_user"
    world.queue.sent.clear()

    assert beat.recover_orphaned_queued_tool_runs(world.core) == 2
    # Second pass must NOT requeue q-mid a second time (NX guard).
    assert beat.recover_orphaned_queued_tool_runs(world.core) == 0
    assert ("autopwn.tool", "q-mid") in world.queue.sent
    assert sum(1 for _t, rid in world.queue.sent if rid == "q-mid") == 1
    with world.core.db.session() as s:
        assert s.get(ToolRun, "q-fresh").status == "queued"
        assert s.get(ToolRun, "q-mid").status == "queued"
        dead = s.get(ToolRun, "q-dead")
        assert dead.status == "failed" and "queue" in dead.error.lower()
        sess = s.get(AgentSession, sid)
        assert sess.status == "running" and not (sess.memory or {}).get("waiting_on")
    assert beat.recover_orphaned_queued_tool_runs in beat.JOBS
