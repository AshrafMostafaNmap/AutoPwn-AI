"""Security regression tests for tool_runs.submit, R15 target extraction, scheme checks, and R13."""
from __future__ import annotations

import pytest

from autopwn.db.tables import Approval, ToolRun
from autopwn.services import tool_runs
from autopwn.services.errors import Conflict, Forbidden, Invalid, NotFound
from tests.services.test_agent import NO_DNS, running
from tests.services.test_findings import found


def test_submit_blocks_dual_targets_and_out_of_scope_url(world):
    sid = running(world, "ana", tool="nuclei", targets=["10.0.0.5"])
    with pytest.raises((Forbidden, Invalid)):
        tool_runs.submit(
            world.core, world.actor("ana"), sid, "nuclei",
            {"targets": ["10.0.0.5"], "url": "http://10.0.0.99/admin"},
            resolver=NO_DNS,
        )
    with pytest.raises((Forbidden, Invalid)):
        tool_runs.submit(
            world.core, world.actor("ana"), sid, "nuclei",
            {"targets": ["10.0.0.5"], "urls": ["http://10.0.0.99/admin"]},
            resolver=NO_DNS,
        )


def test_submit_blocks_non_http_schemes_in_browser_session(world):
    sid = running(world, "ana", tool="browser_session", targets=["10.0.0.5"])
    for bad_url in ("file:///etc/passwd", "chrome://settings", "javascript:alert(1)"):
        with pytest.raises(Invalid) as exc:
            tool_runs.submit(
                world.core, world.actor("ana"), sid, "browser_session",
                {"action": "navigate", "url": bad_url}, resolver=NO_DNS,
            )
        assert exc.value.code == "invalid_scheme"


def test_submit_validates_cdp_intercept_and_cookie_urls(world):
    sid_cdp = running(world, "ana", tool="browser_eval_capture", targets=["10.0.0.5"])
    with pytest.raises(Forbidden) as exc1:
        tool_runs.submit(
            world.core, world.actor("ana"), sid_cdp, "browser_eval_capture",
            {"action": "cdp", "method": "Page.navigate", "params": {"url": "http://10.0.0.99/"}},
            resolver=NO_DNS,
        )
    assert exc1.value.code == "not_in_task"

    sid_int = running(world, "ana", tool="browser_inspect_network", targets=["10.0.0.5"])
    with pytest.raises(Forbidden) as exc2:
        tool_runs.submit(
            world.core, world.actor("ana"), sid_int, "browser_inspect_network",
            {"action": "intercept_rule", "rule": {"action": "modify", "url": "*", "set_url": "http://10.0.0.99/"}},
            resolver=NO_DNS,
        )
    assert exc2.value.code == "not_in_task"
    with pytest.raises(Forbidden) as exc2b:
        tool_runs.submit(
            world.core, world.actor("ana"), sid_int, "browser_inspect_network",
            {"action": "replay", "target_url": "http://10.0.0.99/admin"},
            resolver=NO_DNS,
        )
    assert exc2b.value.code == "not_in_task"

    sid_ck = running(world, "ana", tool="browser_inspect_storage", targets=["10.0.0.5"])
    with pytest.raises(Forbidden) as exc3:
        tool_runs.submit(
            world.core, world.actor("ana"), sid_ck, "browser_inspect_storage",
            {"action": "set_cookie", "cookies": [{"name": "a", "value": "b", "url": "http://10.0.0.99/"}]},
            resolver=NO_DNS,
        )
    assert exc3.value.code == "not_in_task"
    with pytest.raises(Forbidden) as exc3b:
        tool_runs.submit(
            world.core, world.actor("ana"), sid_ck, "browser_inspect_storage",
            {"action": "delete_cookie", "name": "a", "cookie_url": "http://10.0.0.99/"},
            resolver=NO_DNS,
        )
    assert exc3b.value.code == "not_in_task"


def test_submit_handles_invalid_target_and_queue_send_failure(world, monkeypatch):
    sid = running(world, "ana", tool="http_request", targets=["10.0.0.5"])
    with pytest.raises(Invalid) as exc:
        tool_runs.submit(
            world.core, world.actor("ana"), sid, "http_request",
            {"targets": ["-invalid"]}, resolver=NO_DNS,
        )
    assert exc.value.code == "invalid_target"

    def boom(*_a, **_kw):
        raise RuntimeError("redis down")

    monkeypatch.setattr(world.core.queue, "send", boom)
    with pytest.raises(Conflict) as qexc:
        tool_runs.submit(
            world.core, world.actor("ana"), sid, "http_request",
            {"targets": ["10.0.0.5"], "path": "/"}, resolver=NO_DNS,
        )
    assert qexc.value.code == "queue_unavailable"
    with world.core.db.session() as s:
        runs = s.query(ToolRun).filter_by(session_id=sid).all()
        assert len(runs) == 1 and runs[0].status == "failed"


def test_await_approval_rejects_foreign_finding_id(world):
    from autopwn.domain.agent_plan import Klass

    (ben_finding,) = found(world, "ben", ("10.0.0.6", 80, 7.5))
    sid = running(world, "ana", klass=Klass.INTRUSIVE, tool="validate_finding", targets=["10.0.0.5"])
    with pytest.raises(NotFound):
        tool_runs.submit(
            world.core, world.actor("ana"), sid, "validate_finding",
            {"targets": ["10.0.0.5"], "finding_id": ben_finding},
            resolver=NO_DNS,
        )
    with world.core.db.session() as s:
        assert s.query(Approval).filter_by(finding_id=ben_finding).count() == 0


def test_contract_excludes_denied_cancelled_expired_from_max_calls(world):
    sid = running(world, "ana", tool="http_request", targets=["10.0.0.5"])
    # max_calls=3 in running() helper; insert 3 denied/cancelled/expired runs
    with world.core.db.session() as s:
        for i, st in enumerate(("denied", "cancelled", "denied")):
            s.add(ToolRun(
                id=f"tr-old-{i}", lab_id="web", owner_id="ana", session_id=sid,
                task_ref="T1", tool="http_request", args={}, klass="touch",
                queue="tools", status=st, created_at=world.core.clock(),
            ))
    run = tool_runs.submit(
        world.core, world.actor("ana"), sid, "http_request",
        {"targets": ["10.0.0.5"], "path": "/ok"}, resolver=NO_DNS,
    )
    assert run.status == "queued"


def test_tool_runs_submit_enforces_r13_max_two_active_tools(world):
    from autopwn.services.errors import TooMany

    sid = running(world, "ana", tool="http_request", targets=["10.0.0.5"])
    r1 = tool_runs.submit(world.core, world.actor("ana"), sid, "http_request", {"targets": ["10.0.0.5"]}, resolver=NO_DNS)
    r2 = tool_runs.submit(world.core, world.actor("ana"), sid, "http_request", {"targets": ["10.0.0.5"]}, resolver=NO_DNS)
    assert r1.status == "queued" and r2.status == "queued"
    with pytest.raises(TooMany) as exc:
        tool_runs.submit(world.core, world.actor("ana"), sid, "http_request", {"targets": ["10.0.0.5"]}, resolver=NO_DNS)
    assert exc.value.code == "tool_limit"
    # Finishing one frees the slot
    world.change(ToolRun, r1.id, status="completed")
    r3 = tool_runs.submit(world.core, world.actor("ana"), sid, "http_request", {"targets": ["10.0.0.5"]}, resolver=NO_DNS)
    assert r3.status == "queued"


def test_lock_lab_uses_exclusive_for_update():
    from sqlalchemy import select
    from sqlalchemy.dialects import postgresql

    from autopwn.db import findings as db_findings
    from autopwn.db.tables import Lab

    assert "key_share=True" not in db_findings.lock_lab.__code__.co_consts
    import inspect
    src = inspect.getsource(db_findings.lock_lab)
    assert "key_share" not in src and "with_for_update()" in src
    sql = str(select(Lab).where(Lab.id == "x").with_for_update().compile(dialect=postgresql.dialect()))
    assert "FOR UPDATE" in sql and "KEY SHARE" not in sql


def test_permission_exposure_sync_allow_vs_deny_across_agent_tool_runs_and_mcp(world):
    """Feature C mandatory test: a single tools.* deny override omits the tool from agent Tier-1
    directory, blocks toolkit.dispatch and tool_runs.submit (403), AND omits/blocks in MCP."""
    import asyncio

    import httpx

    from autopwn.agent import context, deps
    from autopwn.mcp import create_mcp_app
    from autopwn.services import permissions, tokens
    from autopwn.toolkit import dispatch

    sid = running(world, "ana", tool="http_request", targets=["10.0.0.5"])

    # Baseline: tools.http_craft allowed -> visible everywhere.
    with world.core.db.session() as s:
        caps_before = deps.permitted_capabilities(s, world.actor("ana"), "web")
    assert "tools.http_craft" in caps_before

    # Deny tools.http_craft on ana via user_permission_overrides.
    permissions.set_user_permission(world.core, world.actor("root"), "ana", "tools.http_craft", effect="deny", reason="sync")

    with world.core.db.session() as s:
        from autopwn.db.tables import AgentSession
        sess = s.get(AgentSession, sid)
        s.expunge(sess)
        caps_after = deps.permitted_capabilities(s, world.actor("ana"), "web")
    assert "tools.http_craft" not in caps_after

    # 1. Agent context Tier-1 directory omits http_request when denied.
    prompt = context.block(
        world.core, world.actor("ana"), sess, deps.Budget(5000, 10, 5), allowed_caps=caps_after,
    )
    assert "`http_request` |" not in prompt

    # 2. toolkit.dispatch blocks execution with forbidden (even if caller passes stale allowed_caps!).
    res = dispatch(
        world.core, world.actor("ana"), sid, "http_request",
        {"targets": ["10.0.0.5"], "path": "/"},
        allowed_caps={"tools.http_craft"},
    )
    assert not res.ok and res.data.get("code") == "forbidden"

    # 3. tool_runs.submit blocks execution with 403 Forbidden.
    with pytest.raises(Forbidden) as exc:
        tool_runs.submit(
            world.core, world.actor("ana"), sid, "http_request",
            {"targets": ["10.0.0.5"], "path": "/"}, resolver=NO_DNS,
        )
    assert exc.value.code == "forbidden"

    # 4. MCP Streamable HTTP default permission_checker omits http_request from tools/list AND blocks tools/call.
    pat = tokens.create(world.core, world.actor("ana"), "sync-cli").value
    app = create_mcp_app(world.core)
    hdrs = {
        "Authorization": f"Bearer {pat}",
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
    }

    async def _check_mcp():
        async with app.app.router.lifespan_context(app.app):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8444") as cli:
                r_list = await cli.post("/mcp", headers=hdrs, json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
                assert r_list.status_code == 200, r_list.text
                names = {t["name"] for t in r_list.json()["result"]["tools"]}
                assert "http_request" not in names and "nmap" in names
                r_call = await cli.post("/mcp", headers=hdrs, json={
                    "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                    "params": {"name": "http_request", "arguments": {"session_id": sid, "targets": ["10.0.0.5"], "path": "/"}},
                })
                assert r_call.status_code == 200, r_call.text
                res_obj = r_call.json()["result"]
                assert res_obj["isError"] is True and "forbidden" in res_obj["content"][0]["text"]

    asyncio.run(_check_mcp())


def test_cyber_range_auto_skips_approval_but_policy_blocks_out_of_scope_and_viewer(world):
    """Feature C mandatory test: cyber_range_auto skips manual approval pause for permitted
    in-scope touch & intrusive (when auto_approve_intrusive=True) while still enforcing R15 scope,
    viewer read-only block, audit trail, and instant Cancel/Stop."""
    from sqlalchemy import select

    from autopwn.agent import context, deps
    from autopwn.db.tables import AgentSession, AuditEvent
    from autopwn.domain.agent_plan import Klass
    from autopwn.services import agent_plans, agent_sessions, labs

    root = world.actor("root")
    ana = world.actor("ana")
    vic = world.actor("vic")

    # Configure lab "web" to cyber_range_auto with auto_approve_intrusive=False first.
    labs.update(world.core, root, "web", {
        "roe": {"allowed": ["discovery", "port_scan", "vuln_scan", "web", "validation"], "rate": "balanced",
                "autonomy_mode": "cyber_range_auto", "auto_approve_intrusive": False},
    })
    sid = agent_sessions.create(world.core, ana, "web").id
    from tests.services.test_agent import a_plan
    proposed = agent_plans.propose(world.core, ana, sid, a_plan(tool="validate_finding", targets=["10.0.0.5"], klass=Klass.INTRUSIVE))
    # With auto_approve_intrusive=False, intrusive plan stays in PLAN and tool_run awaits approval.
    assert agent_plans.state(world.core, ana, sid).approved_rev is None
    agent_plans.approve(world.core, ana, sid, proposed.rev)
    (fid,) = found(world, "ana", ("10.0.0.5", 80, 9.0))
    run_manual = tool_runs.submit(
        world.core, ana, sid, "validate_finding",
        {"finding_id": fid, "targets": ["10.0.0.5"]}, resolver=NO_DNS,
    )
    assert run_manual.status == "awaiting_approval"

    # Now enable auto_approve_intrusive=True on cyber_range_auto.
    labs.update(world.core, root, "web", {
        "roe": {"allowed": ["discovery", "port_scan", "vuln_scan", "web", "validation"], "rate": "balanced",
                "autonomy_mode": "cyber_range_auto", "auto_approve_intrusive": True},
    })
    sid2 = agent_sessions.create(world.core, ana, "web").id
    # Plan containing intrusive task auto-approves immediately under cyber_range_auto + auto_approve_intrusive!
    p2 = agent_plans.propose(world.core, ana, sid2, a_plan(tool="validate_finding", targets=["10.0.0.5"], klass=Klass.INTRUSIVE))
    assert agent_plans.state(world.core, ana, sid2).approved_rev == p2.rev

    # Context P0 exposes autonomy_mode and Tier-1 shows `auto` (not `approval_required`) for intrusive.
    with world.core.db.session() as s:
        sess2 = s.get(AgentSession, sid2)
        s.expunge(sess2)
    blk = context.block(world.core, ana, sess2, deps.Budget(5000, 10, 5))
    assert "cyber_range_auto" in blk
    val_line = next(ln for ln in blk.splitlines() if ln.startswith("- `validate_finding`"))
    assert val_line.endswith("| auto")

    # Permitted in-scope intrusive run queues immediately without manual approval pause, AND is audited.
    run_auto = tool_runs.submit(
        world.core, ana, sid2, "validate_finding",
        {"finding_id": fid, "targets": ["10.0.0.5"]}, resolver=NO_DNS,
    )
    assert run_auto.status == "queued" and run_auto.approval_id is None
    with world.core.db.session() as s:
        actions = set(s.scalars(select(AuditEvent.action)).all())
    assert "agent.tool_auto_approved" in actions and "agent.plan_auto_approved" in actions

    # Out-of-scope target is STILL blocked by R15 / policy.
    with pytest.raises((Forbidden, Invalid)):
        tool_runs.submit(
            world.core, ana, sid2, "validate_finding",
            {"finding_id": fid, "targets": ["10.0.0.99"]}, resolver=NO_DNS,
        )

    # Viewer is STILL strictly blocked in cyber_range_auto.
    with pytest.raises(Forbidden):
        agent_sessions.create(world.core, vic, "web")

    # Cancel/Stop still works immediately.
    cancelled = agent_sessions.cancel(world.core, ana, sid2)
    assert cancelled.status == "idle"
    with world.core.db.session() as s:
        assert s.get(ToolRun, run_auto.id).status == "cancelled"


def test_tool_runs_single_dns_resolve_audits_policy_denial_and_tool_status_blocks_cross_session(world):
    from sqlalchemy import select

    from autopwn.db.tables import AuditEvent
    from autopwn.services import agent_plans, agent_sessions, labs
    from autopwn.toolkit import dispatch
    from tests.services.test_agent import a_plan

    ana = world.actor("ana")
    root = world.actor("root")
    sid1 = agent_sessions.create(world.core, ana, "web").id
    sid2 = agent_sessions.create(world.core, ana, "web").id
    p1 = agent_plans.propose(world.core, ana, sid1, a_plan(tool="http_request", targets=["10.0.0.5"]))
    agent_plans.approve(world.core, ana, sid1, p1.rev)
    p2 = agent_plans.propose(world.core, ana, sid2, a_plan(tool="http_request", targets=["10.0.0.5"]))
    agent_plans.approve(world.core, ana, sid2, p2.rev)

    calls: list[str] = []

    def counting_dns(name: str) -> list[str]:
        calls.append(name)
        return ["10.0.0.5"] if name == "box.internal" else []

    run = tool_runs.submit(
        world.core, ana, sid1, "http_request",
        {"url": "http://box.internal/health"}, resolver=counting_dns,
    )
    # R1: host resolved exactly once per submit (no double DNS resolution)
    assert calls == ["box.internal"]

    # Cross-session tool_status must NOT reveal sid1's run inside sid2
    res_other = dispatch(world.core, ana, sid2, "tool_status", {"run": run.id})
    assert not res_other.ok

    # Policy denial (locked lab) writes agent.tool_refused audit event
    labs.update(world.core, root, "web", {"locked": True})
    with pytest.raises(Forbidden):
        tool_runs.submit(world.core, ana, sid1, "http_request", {"targets": ["10.0.0.5"], "path": "/"}, resolver=NO_DNS)
    with world.core.db.session() as s:
        refused = list(s.scalars(select(AuditEvent).where(AuditEvent.action == "agent.tool_refused")).all())
    assert any("locked" in str(ev.data).lower() for ev in refused)
