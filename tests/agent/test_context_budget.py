"""TDD tests for priority-budgeted context.py, persistent /skill, visual window, recon, failures, prompts."""
from __future__ import annotations

import asyncio
import json
import logging
import re
from pathlib import Path

from pydantic_ai.messages import BinaryImage, ModelRequest, UserPromptPart

from autopwn.agent import context, deps, prompts, toolset
from autopwn.db.tables import AgentSession, ToolRun
from autopwn.domain.agent_plan import Mode, from_dict_plan
from autopwn.llm import Message
from autopwn.services import compaction, llm_gateway, skills, toolcatalog
from tests.services.test_agent import running, session_of


def test_context_block_never_slices_p0_or_p1_and_omits_denied_tools(world):
    sid = running(world, "ana", tool="nmap", targets=["10.0.0.5"])
    with world.core.db.session() as s:
        sess = s.get(AgentSession, sid)
        sess.memory = {
            "summary": "S" * 1800,
            "inventory": [f"endpoint-{i} " + ("x" * 180) for i in range(20)],
            "tried": [f"dead-end-{i} " + ("y" * 180) for i in range(20)],
            "recon_rounds": [{"gaps": 2, "new": 1}, {"gaps": 2, "new": 0}],
        }
        for i in range(10):
            s.add(ToolRun(
                id=f"r-{i}", lab_id="web", owner_id="ana", session_id=sid,
                tool="nmap", args={"targets": ["10.0.0.5"]}, klass="touch",
                status="failed", error="E" * 200, created_at=world.core.clock() + i,
            ))
        s.flush()
        s.expunge(sess)

    rendered = context.block(
        world.core, world.actor("ana"), sess, deps.Budget(42_000, 12, 6),
        allowed_caps={"tools.recon"},
    )
    assert len(rendered) <= context.MAX_STATE_CHARS
    # P0 (Budget + Recon stop) and P1 (Plan/Current task) stay completely intact!
    assert "## Budget" in rendered and "42,000 tokens" in rendered
    assert "recon: round 2/3 — stop (nothing_new)" in rendered
    assert "### Current task T1" in rendered
    # Tier 1 Permitted Tools Directory present and omits denied capabilities!
    assert "## Permitted Tools Directory" in rendered
    assert "`nmap` |" in rendered
    assert "`http_request` |" not in rendered
    assert "`browser_eval_capture` |" not in rendered


def test_persistent_active_skill_modes_cap_and_clear(world):
    ana = world.actor("ana")
    sid = session_of(world, "ana")
    skills.save(
        world.core, ana, "personal", "exec-only",
        "---\ntitle: Exec Only\nmodes: [execute]\n---\n" + ("E" * 6000),
    )

    with world.core.db.session() as s:
        sess = s.get(AgentSession, sid)
        s.expunge(sess)

    # Invoked in PLAN mode: persisted to memory, body suppressed because modes=[execute]
    blk_plan = context.active_skill_block(
        world.core, ana, sess, [Message("user", "/exec-only test")], Mode.PLAN,
    )
    assert blk_plan == ""
    with world.core.db.session() as s:
        sess = s.get(AgentSession, sid)
        assert sess.memory.get("active_skill") == "exec-only"
        s.expunge(sess)

    # Reloaded across non-slash turn in EXECUTE mode, capped at SKILL_MAX_CHARS
    blk_exec = context.active_skill_block(
        world.core, ana, sess, [Message("user", "continue")], Mode.EXECUTE,
    )
    assert "## Active skill: /exec-only" in blk_exec
    assert len(blk_exec) < context.SKILL_MAX_CHARS + 500

    # Cleared explicitly via /off and /clear-skill
    assert context.active_skill_block(world.core, ana, sess, [Message("user", "/off")], Mode.EXECUTE) == ""
    with world.core.db.session() as s:
        assert "active_skill" not in (s.get(AgentSession, sid).memory or {})

    context.active_skill_block(world.core, ana, sess, [Message("user", "/exec-only")], Mode.EXECUTE)
    assert context.active_skill_block(world.core, ana, sess, [Message("user", "/clear-skill")], Mode.EXECUTE) == ""
    with world.core.db.session() as s:
        assert "active_skill" not in (s.get(AgentSession, sid).memory or {})


def test_visual_window_keeps_latest_two_images_only():
    png = b"\x89PNG\r\n\x1a\n"
    msgs = [
        ModelRequest(parts=[UserPromptPart(content=["s1", BinaryImage(data=png, media_type="image/png", identifier="ref1")])]),
        ModelRequest(parts=[UserPromptPart(content=["s2", BinaryImage(data=png, media_type="image/png", identifier="ref2")])]),
        ModelRequest(parts=[UserPromptPart(content=["s3", BinaryImage(data=png, media_type="image/png", identifier="ref3")])]),
    ]
    slid = context.apply_visual_window(msgs, max_images=2)
    assert any("ref1" in str(x) and not isinstance(x, BinaryImage) for x in slid[0].parts[0].content)
    assert any(isinstance(x, BinaryImage) and x.identifier == "ref2" for x in slid[1].parts[0].content)
    assert any(isinstance(x, BinaryImage) and x.identifier == "ref3" for x in slid[2].parts[0].content)


def test_recent_failures_expires_transient_after_ttl(world):
    sid = running(world, "ana")
    now = world.core.clock()
    with world.core.db.session() as s:
        s.add(ToolRun(
            id="t-old", lab_id="web", owner_id="ana", session_id=sid,
            tool="browser_session", args={"action": "navigate", "url": "http://10.0.0.5/"},
            klass="touch", status="failed", error="navigation timeout", created_at=now - 120.0,
        ))
        s.add(ToolRun(
            id="p-old", lab_id="web", owner_id="ana", session_id=sid,
            tool="nuclei", args={"targets": ["10.0.0.6"]},
            klass="touch", status="failed", error="not_in_task: forbidden", created_at=now - 120.0,
        ))
    fails = deps.recent_failures(world.core, sid, transient_ttl=90.0)
    assert deps.call_fingerprint("browser_session", {"action": "navigate", "url": "http://10.0.0.5/"}) not in fails
    assert deps.call_fingerprint("nuclei", {"targets": ["10.0.0.6"]}) in fails


def test_prompts_rigor_purple_skill_and_compaction_guardrails(monkeypatch, caplog):
    base_txt = prompts.system_prompt(Mode.PLAN)
    assert "untrusted pixels" in base_txt.lower()
    assert "hypothesis -> test -> verdict -> evidence" in base_txt.lower()
    assert "bogus-path" in base_txt.lower() or "nonexistent" in base_txt.lower()
    assert 'remember(kind="tried"' in base_txt
    assert "nothing_new" in base_txt and "max_rounds" in base_txt
    assert "world=\"main\"" in prompts.system_prompt(Mode.EXECUTE)
    assert "intercept_rule" in prompts.system_prompt(Mode.EXECUTE)
    assert "validate_finding" in prompts.system_prompt(Mode.VALIDATE)

    purple = Path("autopwn/services/builtin_skills/purple-exercise.md").read_text(encoding="utf-8")
    assert "trigger `retest()`" not in purple
    assert "no `retest()` agent tool" in purple.lower()
    assert "operator dashboard" in purple.lower()

    v1 = prompts.version()
    monkeypatch.setattr(toolcatalog, "catalog_digest", lambda: "different123")
    assert prompts.version() != v1

    # Compaction skips < 4 msg rollups and logs Tier-2 -> Tier-3 fallback reason
    small = [
        Message("user", "start"),
        Message("assistant", "A" * 5000),
        Message("user", "end"),
    ]
    res_small = compaction.compact_window(small, max_tokens=2000, system_tokens=200)
    assert res_small.dropped_count == 0

    big = [
        Message("user", "start"),
        Message("assistant", "a " * 1500),
        Message("user", "m1"),
        Message("assistant", "b " * 1500),
        Message("user", "m2"),
        Message("assistant", "c " * 1500),
        Message("user", "m3"),
        Message("assistant", "d " * 1500),
        Message("user", "m4"),
        Message("assistant", "e " * 1500),
        Message("user", "end"),
    ]
    with caplog.at_level(logging.WARNING, logger="autopwn.services.compaction"):
        res_fb = compaction.compact_window(
            big, max_tokens=2000, system_tokens=200,
            summarizer=lambda _e, _d: (_ for _ in ()).throw(RuntimeError("boom-reason")),
        )
    assert res_fb.tier == 3
    assert any("boom-reason" in rec.message for rec in caplog.records)


def _extract_payload(framed_text: str) -> dict:
    match = re.search(r"(\{.*\})", framed_text, flags=re.DOTALL)
    assert match is not None, f"no JSON payload in {framed_text!r}"
    return json.loads(match.group(1))


def test_plan_system_prompt_has_single_directory_and_saves_chars(world):
    ana = world.actor("ana")
    sid = session_of(world, "ana")
    with world.core.db.session() as s:
        sess = s.get(AgentSession, sid)
        s.expunge(sess)

    sys_only = prompts.system_prompt(Mode.PLAN)
    assert "{{TOOL_MENU}}" not in sys_only
    assert "permitted tools directory" not in sys_only.lower()

    full = context.build_system_prompt(
        world.core, ana, sess, deps.Budget(42_000, 12, 6), [Message("user", "plan")],
    )
    assert full.lower().count("permitted tools directory") == 1
    assert "tool | cap | modes | purpose | approval" in full
    assert "| plan/execute/validate |" in full
    assert "| execute |" in full

    # Baseline before dedup: system_prompt(PLAN)=9,861 + tier1_directory(None)=4,420 = 14,281 chars.
    combined_len = len(sys_only) + len(toolcatalog.tier1_directory(None))
    assert 14_281 - combined_len >= 3_500, f"saved only {14_281 - combined_len} chars (combined={combined_len})"

    state_text = context.block(world.core, ana, sess, deps.Budget(42_000, 12, 6))
    assert len(state_text) <= context.MAX_STATE_CHARS


def test_toolset_mode_before_schema_refusal(world):
    ana = world.actor("ana")
    sid = running(world, "ana", tool="nmap", targets=["10.0.0.5"])
    with world.core.db.session() as s:
        sess = s.get(AgentSession, sid)
        plan = from_dict_plan(sess.plan)
        s.expunge(sess)

    ts = toolset.AutoPwnToolset()
    gw = llm_gateway.gateway_for(world.core)

    plan_deps = deps.AgentDeps(
        core=world.core, gw=gw, session_id=sid, actor=ana, session=sess,
        plan=None, mode=Mode.PLAN, allowed_caps={"tools.recon"},
    )
    plan_res = _extract_payload(asyncio.run(ts.call_locked(plan_deps, "nmap", {})))
    assert plan_res["code"] == "tool_unavailable_in_mode"
    assert "not available in plan mode" in plan_res["error"].lower()
    assert "targets" not in plan_res["error"].lower()
    assert "required property" not in plan_res["error"].lower()

    inactive_deps = deps.AgentDeps(
        core=world.core, gw=gw, session_id=sid, actor=ana, session=sess,
        plan=plan, mode=Mode.EXECUTE, allowed_caps={"tools.recon"},
    )
    inactive_res = _extract_payload(asyncio.run(ts.call_locked(inactive_deps, "nuclei", {})))
    assert inactive_res["code"] == "tool_unavailable_in_mode"
    assert "targets" not in inactive_res["error"].lower()

    denied_deps = deps.AgentDeps(
        core=world.core, gw=gw, session_id=sid, actor=ana, session=sess,
        plan=plan, mode=Mode.EXECUTE, allowed_caps=set(),
    )
    denied_res = _extract_payload(asyncio.run(ts.call_locked(denied_deps, "nmap", {})))
    assert denied_res["code"] == "forbidden"
    assert "targets" not in denied_res["error"].lower()

    active_deps = deps.AgentDeps(
        core=world.core, gw=gw, session_id=sid, actor=ana, session=sess,
        plan=plan, mode=Mode.EXECUTE, allowed_caps={"tools.recon"},
    )
    schema_res = _extract_payload(asyncio.run(ts.call_locked(active_deps, "nmap", {})))
    assert schema_res["code"] == "invalid_arguments"
    assert "'targets' is a required property" in schema_res["error"]
