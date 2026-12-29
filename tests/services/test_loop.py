"""The agent loop end to end, driven by a scripted model (T9.4, T9.12, T9.13). No key, no network."""
from __future__ import annotations

import asyncio

import pytest
from sqlalchemy import func, select

from autopwn.agent import deps, turn
from autopwn.db.tables import AgentMessage, AgentSession, EventRow, FindingRow, LlmUsage, ToolRun
from autopwn.llm import scripted
from autopwn.llm.config import ConfigFile, Model
from autopwn.services import agent_plans, agent_sessions
from autopwn.services.llm_gateway import gateway_for
from tests.services.test_agent import running, session_of


@pytest.fixture
def ready(world):
    """A configured model, so the gateway can price a turn; the provider itself is injected per turn."""
    file = ConfigFile(world.core.settings.llm_config)
    file.change(lambda c: (c.models.__setitem__("test/m", Model(approved=True)), c.defaults.update(agent="test/m")))
    return world


def wake(world, sid, text="go"):
    with world.core.db.session() as s:
        s.add(AgentMessage(session_id=sid, role="user", content=text, created_at=world.core.clock()))
        s.get(AgentSession, sid).status = "running"


def _run_turn(core, sid, provider=None):
    return asyncio.run(
        turn.run_turn(
            core, gateway_for(core), sid, provider=provider,
            max_calls=deps.MAX_CALLS, max_steps=deps.MAX_STEPS_PER_TASK, max_tokens=deps.MAX_TOKENS,
        )
    )


def drive(world, sid, *steps):
    return _run_turn(world.core, sid, provider=scripted.ScriptedProvider(list(steps)))


def test_a_crashing_turn_does_not_strand_the_session(ready, world, monkeypatch):
    """An unexpected exception inside a turn must move the session off 'running', or the beat never
    wakes it (resume_stranded only covers waiting_on tool runs) and it hangs forever (live, Dec 17)."""
    from autopwn.agent import runner

    sid = session_of(world, "ana")
    wake(world, sid)  # status -> running

    async def boom(core, gw, session_id, **kw):
        raise RuntimeError("boom")

    monkeypatch.setattr(runner.turn_mod, "run_turn", boom)
    status = runner.run_turn(world.core, sid)  # must not raise
    assert status == "error"
    with world.core.db.session() as s:
        assert s.get(AgentSession, sid).status == "error"  # not left on 'running'


def test_the_watcher_cancels_a_turn_whose_generation_was_bumped(ready, world, monkeypatch):
    """F3 race: cancel-and-restart keeps status 'running', so the watcher must cancel the old turn on a
    generation bump (not just a status change), or the old and new turns run concurrently on one session."""
    from autopwn.agent import runner

    monkeypatch.setattr(runner, "WATCH_EVERY", 0.02)
    sid = session_of(world, "ana")
    with world.core.db.session() as s:
        s.get(AgentSession, sid).status = "running"

    async def slow_turn(core, gw, session_id, **kw):
        await asyncio.sleep(5)
        return "done"

    monkeypatch.setattr(runner.turn_mod, "run_turn", slow_turn)

    def bump_gen():
        with world.core.db.session() as s:
            row = s.get(AgentSession, sid)
            row.memory = {**(row.memory or {}), "turn_gen": int((row.memory or {}).get("turn_gen", 0)) + 1}

    async def run_and_bump():
        task = asyncio.ensure_future(runner._with_watcher(world.core, sid))
        await asyncio.sleep(0.05)
        await asyncio.to_thread(bump_gen)                # a new message would do this
        return await asyncio.wait_for(task, timeout=2)

    assert asyncio.run(run_and_bump()) == "idle"         # cancelled, not "done"


def events_of(world, kind):
    return world.rows(select(EventRow).where(EventRow.kind == kind))


def messages(world, sid):
    return world.rows(select(AgentMessage).where(AgentMessage.session_id == sid).order_by(AgentMessage.id))


# ── scenario: a clear request ──

def test_clear_request_plan_approve_execute(ready, world, monkeypatch):
    from autopwn.adapters import AdapterResult
    from autopwn.domain import Observation
    from autopwn.worker import tools
    monkeypatch.setattr(tools, "get", lambda name: type("F", (), {
        "name": name, "run": lambda self, job, limits=None, **kw: AdapterResult(
            "nuclei", findings=[Observation("nuclei", "git-config", "Git exposed", "10.0.0.5", 80, severity="medium")])})())

    sid = session_of(world, "ana")
    wake(world, sid, "scan web01 for CVEs")
    proposal = {"kind": "full", "goal": "find CVEs on web01", "phases": [
        {"title": "Detect", "tasks": [{"title": "CVEs", "klass": "touch", "tools": ["nuclei"], "targets": ["10.0.0.5"], "max_calls": 3}]}]}
    assert drive(world, sid, scripted.call("propose_plan", **proposal), scripted.say("Plan ready — approve it.")) == "waiting_user"
    assert events_of(world, "plan.proposed") and agent_plans.state(world.core, world.actor("ana"), sid).plan.rev == 1

    agent_plans.approve(world.core, world.actor("ana"), sid, 1)
    task_id = agent_plans.state(world.core, world.actor("ana"), sid).plan.current.id
    wake(world, sid, "go")
    assert drive(world, sid, scripted.call("nuclei", targets=["10.0.0.5"]), scripted.say("Submitted; I'll check it.")) == "waiting_user"
    (run,) = world.rows(select(ToolRun))
    assert run.tool == "nuclei" and run.status == "queued"

    assert tools.run(world.core, run.id) == "completed"                 # the worker runs it and links the task
    wake(world, sid, "and now?")
    assert drive(world, sid, scripted.call("tool_status", run=run.id),
                 scripted.call("update_task", task_id=task_id, status="done"), scripted.say("Done — found a git exposure.")) == "waiting_user"
    assert agent_plans.state(world.core, world.actor("ana"), sid).plan.task(task_id).status.value == "done"
    with world.core.db.session() as s:
        assert s.scalar(select(FindingRow.source)) == "agent"


# ── scenario: waiting on a background run (no polling) ──

def test_waits_on_pending_run_instead_of_polling(ready, world):
    """A tool_status on a still-pending run ends the turn (recording the run) rather than letting the model poll again."""
    sid = running(world, "ana", tool="nmap", targets=["10.0.0.5"])
    with world.core.db.session() as s:
        s.add(ToolRun(id="run1", lab_id="web", owner_id=world.actor("ana").id, session_id=sid,
                      tool="nmap", args={}, klass="touch", status="queued", queue="scans", created_at=world.core.clock()))
    wake(world, sid, "check the scan")
    prov = scripted.ScriptedProvider([
        scripted.call("tool_status", run="run1", wait=0),
        scripted.call("tool_status", run="run1", wait=0),
        scripted.say("all done"),
    ])
    status = _run_turn(world.core, sid, provider=prov)
    assert status == "waiting_user"
    assert len(prov.steps) == 2                      # ended after the first poll; it did not poll again
    with world.core.db.session() as s:
        assert "run1" in (s.get(AgentSession, sid).memory or {}).get("waiting_on", [])


def test_worker_wakes_the_session_when_an_awaited_run_finishes(ready, world, monkeypatch):
    """A background run completing re-wakes the session that was waiting on it, with no user nudge."""
    from autopwn.worker import tools
    monkeypatch.setitem(tools.HANDLERS, "nmap", lambda core, origin, args, ips: tools.Outcome({"ok": True}))
    sid = running(world, "ana", tool="nmap", targets=["10.0.0.5"])
    with world.core.db.session() as s:
        s.add(ToolRun(id="run1", lab_id="web", owner_id=world.actor("ana").id, session_id=sid,
                      tool="nmap", args={}, klass="touch", status="queued", queue="scans", created_at=world.core.clock()))
        agent_sessions.mark_waiting(s, sid, ["run1"])
        s.get(AgentSession, sid).status = "waiting_user"
    world.core.queue.sent.clear()
    assert tools.run(world.core, "run1") == "completed"
    with world.core.db.session() as s:
        row = s.get(AgentSession, sid)
        assert row.status == "running"
        assert "run1" not in (row.memory or {}).get("waiting_on", [])
    assert any(t[0] == "autopwn.agent_turn" and t[1] == sid for t in world.core.queue.sent)


def test_a_repeat_of_a_recently_failed_call_is_blocked_without_rerunning(ready, world):
    """The agent must not re-enqueue an identical call that already failed since the last user message;
    it gets the prior error back and is told to change the call (live Dec 17: endless failed retries)."""
    sid = running(world, "ana", tool="browser_session", targets=["10.0.0.5"])
    wake(world, sid, "open the site")
    with world.core.db.session() as s:
        s.add(ToolRun(id="failed1", lab_id="web", owner_id=world.actor("ana").id, session_id=sid,
                      tool="browser_session", args={"action": "navigate", "url": "http://10.0.0.5/", "_resolved": ["10.0.0.5"]},
                      klass="touch", status="failed", queue="browser",
                      error="navigation timed out; the target may be unreachable from the isolated browser",
                      created_at=world.core.clock()))
    status = drive(world, sid,
                   scripted.call("browser_session", action="navigate", url="http://10.0.0.5/"),
                   scripted.say("understood, I'll change the approach"))
    assert status == "waiting_user"
    with world.core.db.session() as s:                                  # no NEW run was enqueued
        assert s.scalar(select(func.count()).select_from(ToolRun).where(ToolRun.session_id == sid)) == 1
    tool_text = " ".join(m.content for m in messages(world, sid) if m.role == "tool").lower()
    assert "already failed" in tool_text and "unreachable" in tool_text


# ── scenario: missing data -> ask ──

def test_the_agent_asks_when_a_decision_is_missing(ready, world):
    sid = session_of(world, "ana")
    wake(world, sid, "test the website")
    status = drive(world, sid, scripted.call("ask_user", question="Which host?", options=["web01", "db01"]))
    assert status == "waiting_user"
    asked = events_of(world, "question.asked")
    assert asked and asked[0].data["question"] == "Which host?"


# ── scenario: a call outside the plan ──

def test_a_call_outside_the_task_is_refused_and_no_run_is_made(ready, world):
    sid = running(world, "ana", tool="nuclei", targets=["10.0.0.5"])
    wake(world, sid, "scan everything")
    drive(world, sid, scripted.call("nuclei", targets=["10.0.0.6"]), scripted.say("That host is outside my task; proposing a change."))
    assert world.rows(select(ToolRun)) == []
    tool_msgs = [m for m in messages(world, sid) if m.role == "tool"]
    assert tool_msgs and "not_in_task" in tool_msgs[0].content


# ── limits ──

def test_the_loop_guard_pauses_on_a_stuck_call(ready, world):
    sid = running(world, "ana")
    wake(world, sid, "go")
    same = [scripted.call("list_findings") for _ in range(6)]
    assert drive(world, sid, *same) == "paused"
    assert any("Paused" in m.content for m in messages(world, sid) if m.role == "assistant")


def test_a_turn_stops_at_the_call_limit(ready, world, monkeypatch):
    monkeypatch.setattr(deps, "MAX_CALLS", 2)
    sid = running(world, "ana")
    wake(world, sid, "go")
    # each step changes its result (a counter note) so the loop guard does not fire first
    steps = [scripted.call("remember", note=f"fact {i}", kind="note") for i in range(5)]
    assert drive(world, sid, *steps) == "paused"


# ── restart: the window is rebuilt from the database, tool pairs dropped ──

def test_a_new_turn_rebuilds_the_window_without_the_tool_pairs(ready, world):
    sid = running(world, "ana")
    wake(world, sid, "first")
    drive(world, sid, scripted.call("list_findings"), scripted.say("Nothing yet."))
    stored = messages(world, sid)
    assert [m.role for m in stored] == ["user", "assistant", "tool", "assistant"]
    window = deps.start_window(world.core, sid, None)              # the next turn's starting window
    assert all(m.role in ("user", "assistant") for m in window) and all(m.content for m in window)


# ── cancel releases the token reservation (G79) ──

def test_cancelling_mid_call_releases_the_budget(ready, world):
    sid = running(world, "ana")
    wake(world, sid, "go")

    class Slow:
        model_id = "test/m"

        async def acomplete(self, messages, tools=(), *, max_tokens=2048, on_text=None):
            await asyncio.sleep(10)

    async def go():
        task = asyncio.ensure_future(
            turn.run_turn(
                world.core, gateway_for(world.core), sid, provider=Slow(),
                max_calls=deps.MAX_CALLS, max_steps=deps.MAX_STEPS_PER_TASK, max_tokens=deps.MAX_TOKENS,
            )
        )
        await asyncio.sleep(0.05)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
    asyncio.run(go())
    with world.core.db.session() as s:
        assert s.scalar(select(func.count()).select_from(LlmUsage)) == 0    # the reservation was given back


def test_validate_start_window_excludes_executor_assistant_messages(ready, world):
    from autopwn.domain.agent_plan import Mode

    sid = running(world, "ana")
    wake(world, sid, "check login form")
    drive(world, sid, scripted.say("I tried some executor steps."))
    validate_window = deps.start_window(world.core, sid, Mode.VALIDATE)
    assert len(validate_window) >= 1
    assert all(m.role == "user" for m in validate_window)


def test_loop_guard_warn_note_is_deferred_after_all_tool_messages(ready, world):
    from autopwn.llm import Reply, ToolCall, Usage

    sid = running(world, "ana")
    wake(world, sid, "go")
    seen_windows: list[list] = []

    class _RecordingProvider:
        model_id = "test/m"

        def __init__(self):
            self.step = 0

        async def acomplete(self, msgs, tools=(), *, max_tokens=2048, on_text=None):
            seen_windows.append(list(msgs))
            self.step += 1
            if self.step <= 2:
                # Two identical calls in ONE reply triggers LoopGuard warn on the 3rd total call (step 2, call 1)
                return Reply("", [ToolCall(f"a{self.step}", "list_findings", {}), ToolCall(f"b{self.step}", "list_findings", {})], Usage())
            return Reply("done", [], Usage())

    assert _run_turn(world.core, sid, provider=_RecordingProvider()) == "waiting_user"
    # On step 3's window, every assistant(tool_calls) must be followed directly by ALL its tool messages
    # before any warning note appears.
    final_msgs = [m for m in seen_windows[-1] if m.role != "system"]
    i = 0
    while i < len(final_msgs):
        m = final_msgs[i]
        assert m.role != "tool", "warning note broke assistant->tool adjacency!"
        if m.role == "assistant" and m.tool_calls:
            expected = [c.id for c in m.tool_calls]
            got = []
            i += 1
            while i < len(final_msgs) and final_msgs[i].role == "tool":
                got.append(final_msgs[i].tool_call_id)
                i += 1
            assert got == expected
        else:
            i += 1


def test_loop_stops_cleanly_when_access_or_ai_revoked(ready, world):
    from autopwn.db.tables import LabAccess, User

    # 1) ai=False pauses cleanly instead of calling the model
    sid1 = session_of(world, "ana")
    wake(world, sid1, "go")
    world.change(LabAccess, ("web", "ana"), permissions={"ai": False})
    assert drive(world, sid1, scripted.say("should not run")) == "paused"
    with world.core.db.session() as s:
        assert s.get(AgentSession, sid1).status == "paused"
    world.change(LabAccess, ("web", "ana"), permissions={"ai": True})

    # 2) user deactivated pauses cleanly
    sid2 = session_of(world, "ana")
    wake(world, sid2, "go")
    world.change(User, "ana", active=False)
    assert drive(world, sid2, scripted.say("should not run")) == "paused"
    world.change(User, "ana", active=True)

    # 3) user removed from lab pauses cleanly instead of crashing unhandled
    sid3 = session_of(world, "ana")
    wake(world, sid3, "go")
    with world.core.db.session() as s:
        s.delete(s.get(LabAccess, ("web", "ana")))
    assert drive(world, sid3, scripted.say("should not run")) == "paused"
    with world.core.db.session() as s:
        assert s.get(AgentSession, sid3).status == "paused"


def test_approve_handoff_cue_and_tool_mention_and_tool_warning_role(ready, world):
    from autopwn.llm import Reply, ToolCall, Usage

    sid = session_of(world, "ana")
    wake(world, sid, "scan 10.0.0.5 with @nmap")
    seen_system: list[str] = []
    seen_windows: list[list] = []

    class _Spy:
        model_id = "test/m"

        def __init__(self, replies):
            self._replies = list(replies)

        async def acomplete(self, msgs, tools=(), *, max_tokens=2048, on_text=None):
            seen_system.append(msgs[0].content)
            seen_windows.append(list(msgs[1:]))
            return self._replies.pop(0)

    proposal = {"kind": "recon", "goal": "recon 10.0.0.5", "phases": [
        {"title": "Recon", "tasks": [{"title": "Port scan", "klass": "touch", "tools": ["nmap"], "targets": ["10.0.0.5"], "max_calls": 2}]}]}
    spy1 = _Spy([
        Reply("", [ToolCall("p1", "propose_plan", proposal)], Usage()),
        Reply("Proposed recon plan.", [], Usage()),
    ])
    assert _run_turn(world.core, sid, provider=spy1) == "waiting_user"
    assert "## Operator-mentioned tools" in seen_system[0] and "@nmap" in seen_system[0]

    # Approve plan without adding a new user message -> _start_window must inject synthetic EXECUTE handoff cue
    agent_plans.approve(world.core, world.actor("ana"), sid, 1)
    spy2 = _Spy([
        Reply("", [ToolCall("c1", "list_findings", {})], Usage()),
        Reply("", [ToolCall("c2", "list_findings", {})], Usage()),
        Reply("", [ToolCall("c3", "list_findings", {})], Usage()),
        Reply("Finished checking.", [], Usage()),
    ])
    assert _run_turn(world.core, sid, provider=spy2) == "waiting_user"
    assert seen_windows[2][-1].role == "user" and "Plan revision 1 is approved" in seen_windows[2][-1].content
    # LoopGuard warn on 3rd identical list_findings must live inside the tool message (no consecutive assistant msgs)
    final_roles = [m.role for m in seen_windows[-1]]
    assert not any(final_roles[i] == "assistant" and final_roles[i + 1] == "assistant" for i in range(len(final_roles) - 1))
    assert any(m.role == "tool" and "[runtime note]" in m.content for m in seen_windows[-1])


def test_tool_status_long_polls_and_returns_summary_artifact(ready, world, monkeypatch):
    import threading

    from autopwn.adapters import AdapterResult
    from autopwn.domain import Service
    from autopwn.toolkit import dispatch, registry
    from autopwn.worker import tools as worker_tools

    monkeypatch.setattr(worker_tools, "get", lambda name: type("F", (), {
        "name": name, "run": lambda self, job, limits=None, **kw: AdapterResult(
            "nmap", services=[Service("10.0.0.5", 80, name="http", product="nginx")])})())
    monkeypatch.setattr(registry, "_STATUS_POLL_STEP", 0.05)

    sid = running(world, "ana", tool="nmap", targets=["10.0.0.5"])
    queued = dispatch(world.core, world.actor("ana"), sid, "nmap", {"targets": ["10.0.0.5"]})
    run_id = queued.data["run"]

    def _finish_soon():
        import time
        time.sleep(0.1)
        worker_tools.run(world.core, run_id)

    t = threading.Thread(target=_finish_soon, daemon=True)
    t.start()
    status_res = dispatch(world.core, world.actor("ana"), sid, "tool_status", {"run": run_id, "wait": 2})
    t.join(timeout=2)
    assert status_res.ok and status_res.data["status"] == "completed"
    assert status_res.data["artifact"] and len(status_res.data["artifact"]) == 64
    assert status_res.data["summary"]["services"][0]["port"] == 80
    # And read_artifact works seamlessly with the recorded artifact ref
    art = dispatch(world.core, world.actor("ana"), sid, "read_artifact", {"ref": status_res.data["artifact"]})
    assert art.ok and "nginx" in art.data["text"]
