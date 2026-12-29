"""TDD tests for the split Pydantic AI v2 runtime (`deps`, `context`, `model`, `toolset`, `turn`)."""
from __future__ import annotations

import asyncio
import threading
import time
from pathlib import Path

import pytest
from sqlalchemy import select

from autopwn.agent import deps, model, toolset, turn
from autopwn.db.tables import AgentMessage, AgentSession, EventRow, LlmUsage, ToolRun
from autopwn.domain.agent_plan import Klass, Mode, Phase, Plan, PlanKind, Task
from autopwn.llm import LLMError, Reply, Usage, scripted
from autopwn.llm.config import ConfigFile, Model
from autopwn.llm.types import ImageAttachment
from autopwn.services import agent_plans, agent_sessions
from autopwn.services.llm_gateway import LlmGateway, gateway_for
from tests.services.test_agent import running, session_of


def _run_turn(core, sid: str, *, provider=None) -> str:
    return asyncio.run(
        turn.run_turn(
            core, gateway_for(core), sid, provider=provider,
            max_calls=deps.MAX_CALLS, max_steps=deps.MAX_STEPS_PER_TASK, max_tokens=deps.MAX_TOKENS,
        )
    )


@pytest.fixture
def ready(world):
    file = ConfigFile(world.core.settings.llm_config)
    file.change(lambda c: (
        c.models.__setitem__("test/m", Model(approved=True)),
        c.models.__setitem__("test/fast", Model(approved=True)),
        c.models.__setitem__("test/backup", Model(approved=True)),
        c.defaults.update(agent="test/m", agent_fast="test/fast", agent_reason="test/m"),
        c.fallbacks.append("test/backup"),
    ))
    return world


def wake(world, sid: str, text: str = "go") -> None:
    with world.core.db.session() as s:
        s.add(AgentMessage(session_id=sid, role="user", content=text, created_at=world.core.clock()))
        s.get(AgentSession, sid).status = "running"


def test_harness_deleted_and_no_v1_or_private_history_mutations():
    assert not Path("autopwn/agent/harness.py").exists()
    agent_src = "\n".join(p.read_text(encoding="utf-8") for p in Path("autopwn/agent").glob("*.py"))
    assert "history_processors=" not in agent_src
    assert "ctx.state.message_history" not in agent_src


def test_v2_runtime_uses_pydantic_ai_agent_and_gateway_model(ready, world, monkeypatch):
    from pydantic_ai.models import Model as PydanticModel
    from pydantic_ai.toolsets import AbstractToolset

    from autopwn.adapters import AdapterResult
    from autopwn.domain import Service
    from autopwn.worker import tools

    assert issubclass(model.GatewayModel, PydanticModel)
    assert issubclass(toolset.AutoPwnToolset, AbstractToolset)

    monkeypatch.setattr(tools, "get", lambda name: type("F", (), {
        "name": name,
        "run": lambda self, job, limits=None, **kw: AdapterResult(
            "nmap", services=[Service("10.0.0.5", 80, name="http", product="nginx")],
        ),
    })())

    sid = session_of(world, "ana")
    wake(world, sid, "scan 10.0.0.5")
    proposal = {
        "kind": "recon",
        "goal": "discover web ports",
        "phases": [{"title": "Recon", "tasks": [{
            "title": "Port scan", "klass": "touch", "tools": ["nmap"], "targets": ["10.0.0.5"], "max_calls": 2,
        }]}],
    }
    prov1 = scripted.ScriptedProvider([
        scripted.call("propose_plan", **proposal),
        scripted.say("Plan ready for approval."),
    ])
    assert _run_turn(world.core, sid, provider=prov1) == "waiting_user"
    agent_plans.approve(world.core, world.actor("ana"), sid, 1)
    task_id = agent_plans.state(world.core, world.actor("ana"), sid).plan.current.id

    wake(world, sid, "execute")
    prov2 = scripted.ScriptedProvider([
        scripted.call("nmap", targets=["10.0.0.5"]),
        scripted.say("Submitted nmap."),
    ])
    assert _run_turn(world.core, sid, provider=prov2) == "waiting_user"
    (run,) = world.rows(select(ToolRun))
    assert tools.run(world.core, run.id) == "completed"

    wake(world, sid, "finish")
    prov3 = scripted.ScriptedProvider([
        scripted.call("tool_status", run=run.id, wait=0),
        scripted.call("update_task", task_id=task_id, status="done", note="port 80 open"),
        scripted.say("All done."),
    ])
    assert _run_turn(world.core, sid, provider=prov3) == "waiting_user"
    assert agent_plans.state(world.core, world.actor("ana"), sid).plan.task(task_id).status.value == "done"


def test_v2_filters_tools_dynamically_across_mode_transitions_and_activate_tools(ready, world):
    # PLAN mode exposes zero touch tools
    sid = session_of(world, "ana")
    wake(world, sid, "hello")
    prov_plan = scripted.ScriptedProvider([scripted.say("hi")])
    assert _run_turn(world.core, sid, provider=prov_plan) == "waiting_user"
    plan_tool_names = {t.name for t in prov_plan.seen[0][1]}
    assert "propose_plan" in plan_tool_names
    assert plan_tool_names.isdisjoint({"nmap", "nuclei", "http_request", "validate_finding"})

    # EXECUTE mode exposes task's touch tool + activate_tools + record_agent_finding (<= 18 total)
    sid2 = running(world, "ana", tool="nuclei", targets=["10.0.0.5"])
    wake(world, sid2, "run")
    prov_exec = scripted.ScriptedProvider([
        scripted.call("activate_tools", tools=["traffic_diff", "jwt_audit"], reason="inspect traffic"),
        scripted.say("exec ok"),
    ])
    assert _run_turn(world.core, sid2, provider=prov_exec) == "waiting_user"
    step0_names = {t.name for t in prov_exec.seen[0][1]}
    step1_names = {t.name for t in prov_exec.seen[1][1]}
    assert {"nuclei", "activate_tools", "record_agent_finding"} <= step0_names
    assert "nmap" not in step0_names and len(step0_names) <= 18
    # Newly activated tools hot-load on the very next model step!
    assert {"traffic_diff", "jwt_audit"} <= step1_names
    assert len(step1_names) <= 18

    # VALIDATE mode exposes validate_finding only for intrusive task
    sid3 = session_of(world, "ana")
    v_plan = Plan(1, PlanKind.FULL, "validate", [
        Phase("Validate", [Task("T1", "Validate", klass=Klass.INTRUSIVE, tools=["validate_finding"], targets=["10.0.0.5"], max_calls=1)]),
    ])
    agent_plans.propose(world.core, world.actor("ana"), sid3, v_plan)
    agent_plans.approve(world.core, world.actor("ana"), sid3, 1)
    wake(world, sid3, "validate")
    prov_val = scripted.ScriptedProvider([scripted.say("val ok")])
    assert _run_turn(world.core, sid3, provider=prov_val) == "waiting_user"
    val_tool_names = {t.name for t in prov_val.seen[0][1]}
    assert {"validate_finding", "activate_tools", "record_agent_finding"} <= val_tool_names
    assert "nmap" not in val_tool_names
    assert Mode.VALIDATE.value == "validate" and callable(turn.run_turn)


def test_v2_parallelizes_readonly_tools_and_serializes_mutating_calls(ready, world, monkeypatch):
    from autopwn.toolkit.registry import ToolResult

    sid = session_of(world, "ana")  # PLAN mode has list_assets, list_findings, get_coverage in core read
    wake(world, sid, "check parallel reads")

    barrier = threading.Barrier(3, timeout=1.5)
    orig_dispatch = toolset.dispatch

    def _spy_dispatch(core, actor, session_id, name, args, **kw):
        if name in ("list_assets", "list_findings", "get_coverage"):
            barrier.wait()
            return ToolResult(data={"tool": name})
        return orig_dispatch(core, actor, session_id, name, args, **kw)

    monkeypatch.setattr(toolset, "dispatch", _spy_dispatch)
    prov = scripted.ScriptedProvider([
        scripted.calls(("list_assets", {}), ("list_findings", {}), ("get_coverage", {})),
        scripted.say("parallel ok"),
    ])
    assert _run_turn(world.core, sid, provider=prov) == "waiting_user"

    # Serialized mutating session calls (`remember`) preserve order and drop nothing
    monkeypatch.setattr(toolset, "dispatch", orig_dispatch)
    wake(world, sid, "save notes")
    prov2 = scripted.ScriptedProvider([
        scripted.calls(
            ("remember", {"note": "first note", "kind": "note"}),
            ("remember", {"note": "second note", "kind": "note"}),
        ),
        scripted.say("saved"),
    ])
    assert _run_turn(world.core, sid, provider=prov2) == "waiting_user"
    with world.core.db.session() as s:
        notes = (s.get(AgentSession, sid).memory or {}).get("note", [])
        assert notes[-2:] == ["first note", "second note"]


def test_v2_early_stops_batch_on_ask_user(ready, world, monkeypatch):
    sid = session_of(world, "ana")
    wake(world, sid, "clarify")
    called: list[str] = []
    orig_dispatch = toolset.dispatch

    def _track(core, actor, session_id, name, args, **kw):
        called.append(name)
        return orig_dispatch(core, actor, session_id, name, args, **kw)

    monkeypatch.setattr(toolset, "dispatch", _track)
    prov = scripted.ScriptedProvider([
        scripted.calls(
            ("ask_user", {"question": "Which target?", "options": ["web01", "api01"]}),
            ("list_assets", {}),
        ),
        scripted.say("should not run"),
    ])
    assert _run_turn(world.core, sid, provider=prov) == "waiting_user"
    assert called == ["ask_user"]
    assert len(prov.steps) == 1


def test_v2_compaction_summarizer_is_budget_billed_and_emits_compacted(ready, world, monkeypatch):
    from autopwn.services import compaction, llm_gateway

    sid = running(world, "ana")
    with world.core.db.session() as s:
        for i in range(12):
            role = "user" if i % 2 == 0 else "assistant"
            agent_sessions.post(s, sid, role, f"turn {i} " + ("x" * 700), at=world.core.clock() + i)
        s.get(AgentSession, sid).status = "running"

    class StubProv:
        def __init__(self, config, model_id):
            self.model_id = model_id

        def complete(self, messages, tools=(), *, max_tokens=2048, on_text=None):
            return Reply("- condensed summary", usage=Usage(90, 25, 0.001), model=self.model_id)

        async def acomplete(self, messages, tools=(), *, max_tokens=2048, on_text=None):
            return Reply("Done summarizing.", usage=Usage(50, 10, 0.001), model=self.model_id)

    monkeypatch.setattr(llm_gateway, "_make_provider", StubProv)
    monkeypatch.setattr(compaction, "window_budget_tokens", lambda ctx: 200)
    status = asyncio.run(turn.run_turn(world.core, LlmGateway(world.core, provider=StubProv), sid))
    assert status == "waiting_user"
    with world.core.db.session() as s:
        summary_rows = s.scalars(select(LlmUsage).where(LlmUsage.kind == "summary")).all()
        assert len(summary_rows) >= 1
        assert summary_rows[0].tokens_in == 90 and summary_rows[0].tokens_out == 25
        sess = s.get(AgentSession, sid)
        assert int((sess.memory or {}).get("compacted_before_id") or 0) > 0
        ev = s.scalars(select(EventRow).where(EventRow.kind == "session.compacted")).all()
        assert len(ev) >= 1


def test_v2_streams_coalesced_message_deltas_and_releases_budget_on_cancel(ready, world):
    sid = running(world, "ana")
    wake(world, sid, "stream me")

    class StreamProv:
        async def acomplete(self, messages, tools=(), *, max_tokens=2048, on_text=None):
            if on_text:
                for i in range(25):
                    on_text(f"c{i} ")
            return Reply("done", usage=Usage(30, 6, 0.001))

    assert _run_turn(world.core, sid, provider=StreamProv()) == "waiting_user"
    deltas = world.rows(select(EventRow).where(EventRow.kind == "message.delta"))
    assert "".join(e.data["text"] for e in deltas) == "".join(f"c{i} " for i in range(25))
    assert len(deltas) < 10  # 60 ms coalescer collapsed rapid chunks!

    with world.core.db.session() as s:
        for r in s.scalars(select(LlmUsage)).all():
            s.delete(r)

    entered = asyncio.Event()

    class SlowProv:
        async def acomplete(self, messages, tools=(), *, max_tokens=2048, on_text=None):
            entered.set()
            await asyncio.sleep(10)

    wake(world, sid, "cancel me")

    async def cancel_turn():
        task = asyncio.ensure_future(
            turn.run_turn(
                world.core, gateway_for(world.core), sid, provider=SlowProv(),
                max_calls=deps.MAX_CALLS, max_steps=deps.MAX_STEPS_PER_TASK, max_tokens=deps.MAX_TOKENS,
            )
        )
        await asyncio.wait_for(entered.wait(), timeout=2.0)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(cancel_turn())
    with world.core.db.session() as s:
        left = [(r.id, r.kind, r.tokens_in, r.tokens_out) for r in s.scalars(select(LlmUsage)).all()]
        assert left == [], left


def test_v2_gateway_model_blocks_external_image_url_and_toolset_screenshot_vision(ready, world):
    from pydantic_ai.messages import BinaryImage, ImageUrl, ModelRequest, UserPromptPart

    png = b"\x89PNG\r\n\x1a\n" + b"\x00" * 32
    reqs = [ModelRequest(parts=[UserPromptPart(content=[
        "inspect",
        BinaryImage(data=png, media_type="image/png", identifier="sha1"),
        ImageUrl(url="https://evil.example/x.png"),
    ])])]
    converted = model.to_autopwn_messages(reqs, "", allow_images=True)
    assert len(converted[0].attachments) == 1
    assert isinstance(converted[0].attachments[0], ImageAttachment)
    assert "blocked" in converted[0].content.lower()

    # Round-trip back to Pydantic AI keeps BinaryImage intact
    rt = model.from_autopwn_messages(converted)
    assert any(isinstance(x, BinaryImage) for x in rt[0].parts[0].content)

    # Toolset screenshot returns BinaryImage ONLY when vision_enabled=True
    sid = running(world, "ana", tool="browser_eval_capture", targets=["10.0.0.5"])
    sha = world.core.files.put(png)
    with world.core.db.session() as s:
        agent_sessions.record_artifact(s, sid, sha)
    from autopwn.agent.deps import AgentDeps
    from autopwn.toolkit.registry import ToolResult

    res = ToolResult(data={"status": "completed", "screenshot_ref": sha})
    deps_no_vis = AgentDeps(core=world.core, gw=LlmGateway(world.core), session_id=sid, actor=world.actor("ana"), vision_enabled=False)
    deps_vis = AgentDeps(core=world.core, gw=LlmGateway(world.core), session_id=sid, actor=world.actor("ana"), vision_enabled=True)
    assert isinstance(toolset._screenshot_return(deps_no_vis, res, "framed"), str)
    vis_ret = toolset._screenshot_return(deps_vis, res, "framed")
    assert getattr(vis_ret, "return_value", None) == "framed"
    assert any(isinstance(x, BinaryImage) for x in vis_ret.content)


def test_v2_toolset_js_analyzer_disabled_for_scripted_provider(ready, world):
    from autopwn.agent.deps import AgentDeps

    sid = running(world, "ana")
    with world.core.db.session() as s:
        sess = s.get(AgentSession, sid)
        s.expunge(sess)
    deps_scripted = AgentDeps(
        core=world.core, gw=LlmGateway(world.core), session_id=sid,
        actor=world.actor("ana"), session=sess, provider=scripted.ScriptedProvider([]),
    )
    assert toolset.make_js_analyzer(deps_scripted) is None
    deps_live = AgentDeps(
        core=world.core, gw=LlmGateway(world.core), session_id=sid,
        actor=world.actor("ana"), session=sess, provider=None,
    )
    assert callable(toolset.make_js_analyzer(deps_live))


def test_v2_validates_malformed_tool_args_with_schema_hints(ready, world):
    sid = running(world, "ana")
    wake(world, sid, "bad schema args")
    prov = scripted.ScriptedProvider([
        scripted.call("read_artifact"),
        scripted.say("I will provide ref next time."),
    ])
    assert _run_turn(world.core, sid, provider=prov) == "waiting_user"
    tool_msgs = [m.content for m in world.rows(select(AgentMessage).where(AgentMessage.session_id == sid, AgentMessage.role == "tool"))]
    assert tool_msgs and "ref" in tool_msgs[0]


def test_v2_gateway_model_degrades_to_text_only_on_vision_503(ready, world):
    from autopwn.agent.deps import AgentDeps
    from autopwn.llm import LLMError, Message, Reply, Usage

    sid = running(world, "ana")
    with world.core.db.session() as s:
        sess = s.get(AgentSession, sid)
        s.expunge(sess)

    calls: list[list[Message]] = []

    class Vision503Prov:
        async def acomplete(self, messages, tools=(), *, max_tokens=None, on_text=None):
            calls.append(list(messages))
            if any(m.attachments for m in messages):
                raise LLMError("content safety screening is temporarily unavailable", another_may_work=True)
            return Reply("text-only ok", (), Usage(10, 5, 0.0), "vl-model")

    d = AgentDeps(
        core=world.core, gw=LlmGateway(world.core), session_id=sid,
        actor=world.actor("ana"), session=sess, provider=Vision503Prov(),
        model_id="vl-model", vision_enabled=True,
    )
    gw_model = model.GatewayModel(d)
    flusher = model._DeltaFlusher(d)
    img = ImageAttachment(data=b"\x89PNG\r\n\x1a\n", media_type="image/png", name="shot-abc")
    reply = asyncio.run(gw_model._invoke_provider([Message("user", "check", attachments=(img,))], [], flusher))
    assert reply.content == "text-only ok"
    assert len(calls) == 2
    assert len(calls[0][0].attachments) == 1
    assert calls[1][0].attachments == ()
    assert "shot-abc" in calls[1][0].content


def test_v2_toolset_fast_inline_poll_gates_on_redis_and_provider(ready, world, monkeypatch):
    from dataclasses import replace

    from autopwn.agent.deps import AgentDeps
    from autopwn.toolkit.registry import ToolResult

    sid = running(world, "ana", tool="http_request", targets=["10.0.0.5"])
    ts = toolset.AutoPwnToolset()
    gw = LlmGateway(world.core)
    polls: list[str] = []

    def _fake_dispatch(_deps, name, args, poll_inline=False):
        polls.append(name)
        if name == "tool_status":
            return ToolResult(content="done", data={"run": args["run"], "status": "completed", "result": "http:200"})
        return ToolResult(content="queued", data={"run": "r-1", "status": "queued"})

    monkeypatch.setattr(ts, "_run_dispatch", _fake_dispatch)
    monkeypatch.setattr(toolset, "_INLINE_POLL_STEP", 0.0)

    core_with_redis = replace(world.core, redis=object())
    core_no_redis = replace(world.core, redis=None)

    # With scripted provider: no inline poll
    d_prov = AgentDeps(
        core=core_with_redis, gw=gw, session_id=sid, actor=world.actor("ana"),
        provider=scripted.ScriptedProvider([]),
    )
    res_no = asyncio.run(ts._poll_fast_submit(d_prov, "http_request", ToolResult(data={"run": "r-1", "status": "queued"})))
    assert res_no.data["status"] == "queued" and polls == []

    # Live path (redis present, provider None): inline polls to completion
    d_live = AgentDeps(core=core_with_redis, gw=gw, session_id=sid, actor=world.actor("ana"), provider=None)
    res_ok = asyncio.run(ts._poll_fast_submit(d_live, "http_request", ToolResult(data={"run": "r-1", "status": "queued"})))
    assert res_ok.data["status"] == "completed" and polls == ["tool_status"]

    # Without redis: no inline poll
    polls.clear()
    d_noredis = AgentDeps(core=core_no_redis, gw=gw, session_id=sid, actor=world.actor("ana"), provider=None)
    res_noredis = asyncio.run(ts._poll_fast_submit(d_noredis, "browser_session", ToolResult(data={"run": "r-2", "status": "queued"})))
    assert res_noredis.data["status"] == "queued" and polls == []



def test_v2_shares_gateway_cooling_across_turns_per_core(ready, world, monkeypatch):
    from autopwn.services import llm_gateway

    calls: list[str] = []

    class FlakyPrimary:
        def __init__(self, config, model_id):
            self.model_id = model_id

        async def acomplete(self, messages, tools=(), *, max_tokens=2048, on_text=None):
            calls.append(self.model_id)
            if self.model_id == "test/m":
                raise LLMError("rate limited", another_may_work=True)
            return Reply("fallback ok", usage=Usage(20, 5, 0.0), model=self.model_id)

    monkeypatch.setattr(llm_gateway, "_make_provider", FlakyPrimary)
    sid = session_of(world, "ana")
    wake(world, sid, "turn 1")
    assert _run_turn(world.core, sid) == "waiting_user"
    assert calls == ["test/m", "test/backup"]

    calls.clear()
    wake(world, sid, "turn 2")
    assert _run_turn(world.core, sid) == "waiting_user"
    assert calls == ["test/backup"]
    time.sleep(0)


def test_v2_gateway_model_sets_finish_reason_length_when_cut_off(ready, world):
    from pydantic_ai.models import ModelRequestParameters

    from autopwn.agent.deps import AgentDeps

    sid = session_of(world, "ana")
    with world.core.db.session() as s:
        sess = s.get(AgentSession, sid)
        s.expunge(sess)

    class CutOffProv:
        def __init__(self, cut_off: bool):
            self.cut_off = cut_off

        async def acomplete(self, messages, tools=(), *, max_tokens=2048, on_text=None):
            return Reply("", (), Usage(10, 50, 0.0), model="test/m", cut_off=self.cut_off)

    for flag, expected in ((True, "length"), (False, None)):
        d = AgentDeps(
            core=world.core, gw=LlmGateway(world.core), session_id=sid,
            actor=world.actor("ana"), session=sess, model_id="test/m", provider=CutOffProv(flag),
        )
        resp = asyncio.run(model.GatewayModel(d).request([], None, ModelRequestParameters()))
        assert resp.finish_reason == expected


def test_v2_empty_length_and_empty_stop_replies_gracefully_wait_user(ready, world):
    assert deps.MAX_TOKENS is None

    class EmptyProv:
        def __init__(self, cut_off: bool):
            self.cut_off = cut_off

        async def acomplete(self, messages, tools=(), *, max_tokens=2048, on_text=None):
            return Reply("", (), Usage(40, 2048 if self.cut_off else 10, 0.0), model="test/m", cut_off=self.cut_off)

    for cut_off in (True, False):
        sid = session_of(world, "ana")
        wake(world, sid, f"empty reply cut_off={cut_off}")
        status = _run_turn(world.core, sid, provider=EmptyProv(cut_off))
        assert status == "waiting_user"
        with world.core.db.session() as s:
            assert s.get(AgentSession, sid).status == "waiting_user"
            all_assistant = s.scalars(
                select(AgentMessage).where(AgentMessage.session_id == sid, AgentMessage.role == "assistant")
            ).all()
            assert not any((m.content or "") == "" for m in all_assistant)
            assistant_notes = [m.content for m in all_assistant if m.content]
        assert assistant_notes and "output limit" in assistant_notes[-1].lower()


def test_v2_gateway_release_uses_atomic_delete_without_sawarning(ready, world):
    import warnings

    from sqlalchemy import event
    from sqlalchemy.exc import SAWarning

    gw = LlmGateway(world.core)
    rid = gw.reserve("web", "ana", "test/m", "agent", 100)
    statements: list[str] = []

    def _capture(_conn, _cursor, statement, _params, _ctx, _many):
        statements.append(statement.strip().upper())

    event.listen(world.core.db.engine, "before_cursor_execute", _capture)
    try:
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always", SAWarning)
            gw.release(rid)
            gw.release(rid)
    finally:
        event.remove(world.core.db.engine, "before_cursor_execute", _capture)

    assert not [w for w in caught if issubclass(w.category, SAWarning)]
    assert any(stmt.startswith("DELETE FROM LLM_USAGE") for stmt in statements)
    assert not any(stmt.startswith("SELECT") and "LLM_USAGE" in stmt for stmt in statements)
    with world.core.db.session() as s:
        assert s.get(LlmUsage, rid) is None


def test_v2_cyber_range_auto_propose_plan_exposes_execute_tools_next_step(ready, world):
    from autopwn.db.tables import Lab

    with world.core.db.session() as s:
        lab = s.get(Lab, "web")
        roe = dict(lab.roe or {})
        roe["autonomy_mode"] = "cyber_range_auto"
        lab.roe = roe

    sid = session_of(world, "ana")
    wake(world, sid, "plan and scan 10.0.0.5")
    proposal = {
        "kind": "recon",
        "goal": "discover web ports",
        "phases": [{"title": "Recon", "tasks": [{
            "title": "Port scan", "klass": "touch", "tools": ["nmap"], "targets": ["10.0.0.5"], "max_calls": 2,
        }]}],
    }
    prov = scripted.ScriptedProvider([
        scripted.call("propose_plan", **proposal),
        scripted.call("nmap", targets=["10.0.0.5"]),
        scripted.say("Submitted nmap."),
    ])
    assert _run_turn(world.core, sid, provider=prov) == "waiting_user"
    step0_names = {t.name for t in prov.seen[0][1]}
    step1_names = {t.name for t in prov.seen[1][1]}
    assert "nmap" not in step0_names
    assert "nmap" in step1_names
    runs = world.rows(select(ToolRun).where(ToolRun.session_id == sid, ToolRun.tool == "nmap"))
    assert len(runs) == 1


def test_row_locks_compile_to_for_no_key_update_on_postgresql(world):
    from sqlalchemy.dialects import postgresql

    from autopwn.db.tables import User
    from autopwn.services import access, agent_plans, scans, tool_runs

    captured: list[str] = []
    pg = postgresql.dialect()

    class _CaptureSession:
        def scalars(self, query):
            captured.append(str(query.compile(dialect=pg)))
            return self

        def one(self):
            return None

        def one_or_none(self):
            return None

        def scalar(self, _query):
            return 0

    cap = _CaptureSession()
    actor = world.actor("ana")
    tool_runs._check_tool_limit(cap, actor)
    assert "FOR NO KEY UPDATE" in captured[-1] and "FOR UPDATE" not in captured[-1]

    agent_plans.record_result(cap, "s1", "t1", "r1") if False else None  # noqa: SIM210
    sess_q = select(AgentSession).where(AgentSession.id == "s1").with_for_update(key_share=True)
    assert "FOR NO KEY UPDATE" in str(sess_q.compile(dialect=pg))
    user_q = select(User.id).where(User.id == actor.id).with_for_update(key_share=True)
    assert "FOR NO KEY UPDATE" in str(user_q.compile(dialect=pg))

    # Verify source helpers pass key_share=True (and delete_session keeps FOR UPDATE for PK delete).
    import inspect

    assert "with_for_update(key_share=True)" in inspect.getsource(tool_runs._check_tool_limit)
    assert "with_for_update(key_share=True)" in inspect.getsource(scans._refusal)
    assert "with_for_update(key_share=True)" in inspect.getsource(agent_plans.record_result)
    assert "with_for_update(key_share=True)" in inspect.getsource(access.historical_session)
    assert "with_for_update(key_share=True)" in inspect.getsource(agent_sessions._mine)
    assert "with_for_update(key_share=True)" in inspect.getsource(agent_sessions.note_auto_title_attempt)
    assert "with_for_update(key_share=True)" in inspect.getsource(agent_sessions.set_auto_title)
    assert "with_for_update(key_share=True)" in inspect.getsource(agent_sessions.resume_after_run)
    assert "for_delete=True" in inspect.getsource(agent_sessions.delete_session)


def test_v2_failover_retry_emits_delta_and_cancel_during_backoff_releases_budget(ready, world):
    from autopwn.llm.failover import Failover

    sid = running(world, "ana")
    wake(world, sid, "retry politely")
    aslept: list[float] = []
    seen_hooks: list[tuple[str, int, int, float]] = []

    class FlakyOnce:
        def __init__(self):
            self.calls = 0

        async def acomplete(self, messages, tools=(), *, max_tokens=None, on_text=None):
            self.calls += 1
            if self.calls <= 2:
                raise LLMError("rate limited with sk-secretkeyvalue12345", another_may_work=True)
            if on_text:
                on_text("Recovered reply.")
            return Reply("Recovered reply.", usage=Usage(20, 4, 0.0), model="test/m")

    async def fake_asleep(delay: float) -> None:
        aslept.append(delay)

    flaky = FlakyOnce()
    prov = Failover([("test/m", lambda: flaky)], asleep=fake_asleep)
    status = asyncio.run(
        turn.run_turn(
            world.core, gateway_for(world.core), sid, provider=prov,
            on_retry=lambda m, n, mx, d, _e: seen_hooks.append((m, n, mx, d)),
        )
    )
    assert status == "waiting_user" and flaky.calls == 3
    assert aslept == [5.0, 10.0]
    assert seen_hooks == [("test/m", 1, 3, 5.0), ("test/m", 2, 3, 10.0)]

    deltas = "".join(
        e.data["text"] for e in world.rows(select(EventRow).where(EventRow.kind == "message.delta"))
    )
    assert "retrying 1/3 in 5s" in deltas and "retrying 2/3 in 10s" in deltas
    assert "sk-secretkeyvalue12345" not in deltas

    assistant_msgs = [
        m.content for m in world.rows(select(AgentMessage).where(AgentMessage.session_id == sid, AgentMessage.role == "assistant"))
    ]
    assert assistant_msgs[-1] == "Recovered reply."
    assert not any("retrying 1/3" in m for m in assistant_msgs)
    assert len(world.rows(select(LlmUsage))) == 1

    # Cancel during backoff sleep wakes immediately and releases the reservation (G79).
    with world.core.db.session() as s:
        for r in s.scalars(select(LlmUsage)).all():
            s.delete(r)

    entered = asyncio.Event()

    async def blocking_asleep(_delay: float) -> None:
        entered.set()
        await asyncio.sleep(10)

    class AlwaysTransient:
        async def acomplete(self, messages, tools=(), *, max_tokens=None, on_text=None):
            raise LLMError("service unavailable", another_may_work=True)

    wake(world, sid, "cancel while waiting")
    cancel_prov = Failover([("test/m", AlwaysTransient)], asleep=blocking_asleep)

    async def cancel_during_wait():
        task = asyncio.ensure_future(
            turn.run_turn(world.core, gateway_for(world.core), sid, provider=cancel_prov)
        )
        await asyncio.wait_for(entered.wait(), timeout=2.0)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(cancel_during_wait())
    assert world.rows(select(LlmUsage)) == []


def test_v2_runner_wires_on_retry_and_survives_auto_title_error(ready, world, monkeypatch):
    from autopwn.agent import runner

    sid = session_of(world, "ana")
    wake(world, sid)
    received: dict[str, object] = {}

    async def ok_turn(core, gw, session_id, **kw):
        received["on_retry"] = kw.get("on_retry")
        if callable(kw.get("on_retry")):
            kw["on_retry"]("test/m", 1, 3, 5.0, LLMError("rate limited", another_may_work=True))
        return "waiting_user"

    def bad_title(_core, _sid):
        raise RuntimeError("title failure")

    monkeypatch.setattr(runner.turn_mod, "run_turn", ok_turn)
    monkeypatch.setattr(runner.auto_title, "maybe_title_session", bad_title)
    assert runner.run_turn(world.core, sid) == "waiting_user"
    assert callable(received["on_retry"])
    with world.core.db.session() as s:
        assert s.get(AgentSession, sid).status == "running"  # ok_turn didn't mutate status; runner didn't mark error


def test_v2_start_window_injects_completed_runs_and_recent_actions_include_run_id(ready, world):
    from autopwn.agent import context, deps
    from autopwn.db.tables import ToolRun
    from autopwn.domain.agent_plan import from_dict_plan

    sid = running(world, "ana", tool="browser_session", targets=["10.0.0.5"])
    now = world.core.clock()
    art_ref = world.core.files.put(b'{"url":"http://10.0.0.5/#/login","title":"Router","status":200}')
    with world.core.db.session() as s:
        sess = s.get(AgentSession, sid)
        s.add(AgentMessage(session_id=sid, role="user", content="inspect router", created_at=now - 20))
        s.add(ToolRun(
            id="run-ok-123", lab_id="web", owner_id="ana", session_id=sid, task_ref="T1",
            tool="browser_session", args={"url": "http://10.0.0.5/"}, klass="touch", queue="browser",
            status="completed", result_ref=art_ref, created_at=now - 10, finished_at=now - 2,
        ))
        s.add(ToolRun(
            id="run-missing-art", lab_id="web", owner_id="ana", session_id=sid, task_ref="T1",
            tool="nmap", args={"targets": ["10.0.0.5"]}, klass="touch", queue="tools",
            status="completed", result_ref="f" * 64, created_at=now - 9, finished_at=now - 1,
        ))
        sess.memory = {**(sess.memory or {}), "completed_wait_runs": ["run-ok-123", "run-missing-art"]}
        plan = from_dict_plan(sess.plan)

    window = deps.start_window(world.core, sid, Mode.EXECUTE, plan)
    tail = window[-1].content
    assert "[runtime] Background tool run(s) completed:" in tail
    assert "run=run-ok-123" in tail and "title=Router" in tail
    assert "run=run-missing-art" in tail  # missing artifact file handled cleanly
    assert "Do NOT re-submit" in tail

    recent = context._recent_actions(world.core, sid)
    assert "run=run-ok-123" in recent and "[T1]" in recent
    assert "run=run-missing-art" in recent


def test_v2_tool_status_uses_longer_inline_poll_cap_for_browser_tools(ready, world, monkeypatch):
    from autopwn.agent import deps as deps_mod
    from autopwn.agent import toolset as ts_mod
    from autopwn.domain.agent_plan import from_dict_plan
    from autopwn.toolkit.registry import ToolResult

    sid = running(world, "ana", tool="browser_session", targets=["10.0.0.5"])
    loaded = deps_mod.load_session(world.core, sid)
    assert loaded is not None
    actor, sess, active = loaded
    d = deps_mod.AgentDeps(
        core=world.core, gw=gateway_for(world.core), session_id=sid,
        actor=actor, session=sess, plan=from_dict_plan(sess.plan), mode=Mode.EXECUTE, active_user=active,
    )
    ts = ts_mod.AutoPwnToolset()
    monkeypatch.setattr(ts_mod, "INLINE_POLL_CAP", 0.05)
    monkeypatch.setattr(ts_mod, "BROWSER_INLINE_POLL_CAP", 0.40)
    monkeypatch.setattr(ts_mod, "_INLINE_POLL_STEP", 0.02)

    polls = {"browser": 0, "nmap": 0}

    def fake_dispatch(_deps, name, args, *, poll_inline=False):
        if args.get("run") == "b1":
            polls["browser"] += 1
            st = "completed" if polls["browser"] >= 5 else "running"
            return ToolResult(ok=True, data={"run": "b1", "tool": "browser_session", "status": st})
        polls["nmap"] += 1
        return ToolResult(ok=True, data={"run": "n1", "tool": "nmap", "status": "running"})

    monkeypatch.setattr(ts, "_run_dispatch", fake_dispatch)
    out_b = asyncio.run(ts._call_tool_status(d, {"run": "b1"}))
    assert "completed" in str(out_b) and polls["browser"] >= 5

    out_n = asyncio.run(ts._call_tool_status(d, {"run": "n1"}))
    assert "running" in str(out_n) and polls["nmap"] < 5


def test_v2_blocks_duplicate_completed_scanner_call_across_turns(ready, world):
    from autopwn.agent import deps as deps_mod
    from autopwn.agent import toolset as ts_mod
    from autopwn.db.tables import ToolRun
    from autopwn.domain.agent_plan import from_dict_plan

    sid = running(world, "ana", tool="nse_safe", targets=["10.0.0.5"])
    now = world.core.clock()
    res_ref = world.core.files.put(b'{"summary":"nse ok"}')
    with world.core.db.session() as s:
        sess = s.get(AgentSession, sid)
        s.add(AgentMessage(session_id=sid, role="user", content="scan 10.0.0.5", created_at=now - 30))
        s.add(ToolRun(
            id="nse-done-99", lab_id="web", owner_id="ana", session_id=sid, task_ref="T1",
            tool="nse_safe", args={"targets": ["10.0.0.5"]}, klass="touch", queue="tools",
            status="completed", result_ref=res_ref, created_at=now - 10, finished_at=now - 1,
        ))
        plan = from_dict_plan(sess.plan)

    done_map = deps_mod.recent_completed(world.core, sid, "T1")
    fp = deps_mod.call_fingerprint("nse_safe", {"targets": ["10.0.0.5"]})
    assert done_map[fp] == ("nse-done-99", res_ref)

    loaded = deps_mod.load_session(world.core, sid)
    assert loaded is not None
    actor, sess, active = loaded
    d = deps_mod.AgentDeps(
        core=world.core, gw=gateway_for(world.core), session_id=sid,
        actor=actor, session=sess, plan=plan, mode=Mode.EXECUTE, active_user=active,
        recent_completed=done_map,
    )
    ts = ts_mod.AutoPwnToolset()
    out = asyncio.run(ts.call_locked(d, "nse_safe", {"targets": ["10.0.0.5"]}))
    assert "already completed in this task" in out
    assert "run=nse-done-99" in out
    assert res_ref in out
    with world.core.db.session() as s:
        assert len(list(s.scalars(select(ToolRun).where(ToolRun.session_id == sid)))) == 1


def test_v2_start_window_hydrates_user_image_attachments_and_unwraps_browser_envelope(ready, world):
    import json

    from autopwn.agent import deps, model
    from autopwn.db.tables import ToolRun
    from autopwn.domain.agent_plan import from_dict_plan
    from autopwn.llm.catalog import ModelInfo

    sid = running(world, "ana", tool="browser_session", targets=["10.0.0.5"])
    now = world.core.clock()
    png = b"\x89PNG\r\n\x1a\n" + b"\x00" * 16
    img_sha = world.core.files.put(png)
    env_ref = world.core.files.put(json.dumps({
        "schema_version": 1,
        "kind": "browser_session",
        "data": {"url": "http://10.0.0.5/admin", "title": "Admin Panel", "screenshot_ref": img_sha},
    }).encode("utf-8"))
    with world.core.db.session() as s:
        sess = s.get(AgentSession, sid)
        s.add(AgentMessage(
            session_id=sid, role="user", content="",
            attachments=[{"sha256": img_sha, "mime": "image/png", "name": "login.png", "size": len(png), "width": 1, "height": 1}],
            created_at=now - 5,
        ))
        s.add(ToolRun(
            id="run-env-1", lab_id="web", owner_id="ana", session_id=sid, task_ref="T1",
            tool="browser_session", args={"url": "http://10.0.0.5/admin"}, klass="touch", queue="browser",
            status="completed", result_ref=env_ref, created_at=now - 4, finished_at=now - 1,
        ))
        sess.memory = {**(sess.memory or {}), "completed_wait_runs": ["run-env-1"]}
        plan = from_dict_plan(sess.plan)

    window = deps.start_window(world.core, sid, Mode.EXECUTE, plan)
    img_msgs = [m for m in window if m.attachments]
    assert len(img_msgs) == 1
    assert img_msgs[0].attachments[0].data == png
    assert img_msgs[0].attachments[0].media_type == "image/png"
    assert "url=http://10.0.0.5/admin" in window[-1].content
    assert "title=Admin Panel" in window[-1].content

    # model_supports_vision consults CatalogCache when llm.json leaves vision unset
    gw = gateway_for(world.core)
    gw.catalog_cache.set_ready("openrouter", [ModelInfo(id="openrouter/acme/vl-custom", tools=True, vision=True)])
    d = deps.AgentDeps(core=world.core, gw=gw, session_id=sid)
    assert model.model_supports_vision(d, "openrouter/acme/vl-custom") is True
