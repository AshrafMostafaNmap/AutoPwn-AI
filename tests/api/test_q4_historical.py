"""Q4 & Feature C service-level & API integration tests (removed-member history, overrides, autonomy)."""
from __future__ import annotations

import pytest
from sqlalchemy import select

from autopwn.db.tables import AgentMessage, AgentSession, Approval, LabAccess, ToolRun, UserPermissionOverride
from autopwn.domain.agent_plan import Klass
from autopwn.services import (
    agent_plans,
    agent_sessions,
    approvals,
    findings,
    labs,
    permissions,
    tool_runs,
)
from autopwn.services.errors import Conflict, Forbidden, Invalid, NotFound
from autopwn.services.vault_store import VaultStore
from tests.services.test_agent import NO_DNS, a_plan, running, session_of


def test_q4_removed_member_reads_history_200_mutations_403_live_lab_404(world, client):
    """Q4: removed member retains owner-only read-only history; mutations -> 403 lab_access_revoked;
    foreign callers and live-lab endpoints -> 404."""
    sid = running(world, "ana", tool="http_request", targets=["10.0.0.5"])
    run = tool_runs.submit(
        world.core, world.actor("ana"), sid, "http_request",
        {"targets": ["10.0.0.5"], "path": "/ok"}, resolver=NO_DNS,
    )
    png = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x02\x00\x00\x00\x02\x08\x02\x00\x00\x00" + b"\x00" * 16
    sha = world.core.files.put(png)
    with world.core.db.session() as s:
        agent_sessions.record_artifact(s, sid, sha)
        ap = Approval(
            lab_id="web", tool_run_id=run.id, technique="validate_finding",
            target="10.0.0.5", requested_by="ana", status="pending", created_at=world.clock.now,
        )
        s.add(ap)
        s.flush()
        ap_id = ap.id

    # Seed a vault secret so remove_member leaves history readable without wiping it.
    vstore = VaultStore.from_core(world.core)
    v = vstore.load(sid)
    v.tokenize("secret-history-tok", kind="token", origin="http://10.0.0.5")
    vstore.save(sid, v)

    # Remove ana from lab "web" — atomically cancels active sessions/runs & expires approvals.
    labs.remove_member(world.core, world.actor("sam"), "web", "ana")
    with world.core.db.session() as s:
        assert s.get(LabAccess, ("web", "ana")) is None
        assert s.get(AgentSession, sid).status == "idle"
        assert s.get(ToolRun, run.id).status == "cancelled"
        assert s.get(Approval, ap_id).status == "expired"

    ana = world.actor("ana")
    ben = world.actor("ben")

    # Owner-only historical reads succeed (and report read_only + reason='removed_from_lab').
    listed = agent_sessions.listing(world.core, ana, "web")
    assert [s.id for s in listed.items] == [sid]
    hist = agent_sessions.listing_historical(world.core, ana)
    assert [s.id for s in hist.items] == [sid]
    detail = agent_sessions.get(world.core, ana, sid)
    assert detail.row.id == sid and detail.read_only is True and detail.read_only_reason == "removed_from_lab"
    assert agent_plans.state(world.core, ana, sid).plan is not None
    assert [r.id for r in tool_runs.listing(world.core, ana, sid).items] == [run.id]
    assert tool_runs.flows(world.core, ana, sid).items == []
    assert agent_sessions.read_image_artifact(world.core, ana, sid, sha)[0] == png

    # HTTP reads on existing API routes work for ana on her historical session.
    assert client("ana").get("/api/agent/sessions", params={"lab_id": "web"}).status_code == 200
    assert client("ana").get(f"/api/agent/sessions/{sid}").status_code == 200
    assert client("ana").get(f"/api/agent/sessions/{sid}/plan").status_code == 200
    assert client("ana").get(f"/api/agent/sessions/{sid}/tool-runs").status_code == 200
    assert client("ana").get(f"/api/agent/sessions/{sid}/flows").status_code == 200
    assert client("ana").get(f"/api/agent/sessions/{sid}/artifacts/{sha}").status_code == 200

    # Live-lab endpoints for removed member return 404 (no access to live lab).
    assert client("ana").get("/api/labs/web").status_code == 404
    assert client("ana").get("/api/labs/web/findings").status_code == 404
    assert client("ana").post("/api/agent/sessions", json={"lab_id": "web"}).status_code == 404
    # A removed member with ZERO sessions in lab "other" gets 404 on listing too.
    assert client("ana").get("/api/agent/sessions", params={"lab_id": "other"}).status_code == 404

    # Foreign user gets 404 on every read & mutation of ana's historical session.
    for fn in (
        lambda: agent_sessions.get(world.core, ben, sid),
        lambda: agent_sessions.send(world.core, ben, sid, "steal"),
        lambda: agent_sessions.archive_session(world.core, ben, sid),
        lambda: agent_sessions.delete_session(world.core, ben, sid),
        lambda: agent_plans.reopen(world.core, ben, sid),
    ):
        with pytest.raises(NotFound):
            fn()

    # Every mutation on ana's own historical session returns Forbidden('lab_access_revoked').
    task_id = agent_plans.state(world.core, ana, sid).plan.current.id
    for fn in (
        lambda: agent_sessions.send(world.core, ana, sid, "hello"),
        lambda: agent_sessions.update_session(world.core, ana, sid, title="New"),
        lambda: agent_sessions.resume(world.core, ana, sid),
        lambda: agent_sessions.cancel(world.core, ana, sid),
        lambda: agent_sessions.archive_session(world.core, ana, sid),
        lambda: agent_sessions.delete_session(world.core, ana, sid),
        lambda: agent_sessions.remember(world.core, ana, sid, "note"),
        lambda: agent_plans.approve(world.core, ana, sid, 1),
        lambda: agent_plans.reopen(world.core, ana, sid),
        lambda: agent_plans.skip_task(world.core, ana, sid, task_id),
        lambda: tool_runs.submit(world.core, ana, sid, "http_request", {"targets": ["10.0.0.5"]}, resolver=NO_DNS),
        lambda: findings.record_agent_finding(
            world.core, ana, "web", sid, title="X", target="10.0.0.5", resolver=NO_DNS,
        ),
    ):
        with pytest.raises(Forbidden) as exc:
            fn()
        assert exc.value.code == "lab_access_revoked"

    from autopwn.services import compaction
    with pytest.raises(Forbidden) as exc_c:
        compaction.compact_session_now(world.core, ana, sid)
    assert exc_c.value.code == "lab_access_revoked"

    # HTTP mutation returns 403 lab_access_revoked.
    r_msg = client("ana").post(f"/api/agent/sessions/{sid}/messages", json={"text": "nope"})
    assert r_msg.status_code == 403 and r_msg.json()["code"] == "lab_access_revoked"


def test_archive_delete_session_and_my_approvals(world):
    sid = running(world, "ana", klass=Klass.INTRUSIVE, tool="validate_finding", targets=["10.0.0.5"])
    vstore = VaultStore.from_core(world.core)
    v = vstore.load(sid)
    v.tokenize("delete-me-secret", kind="token", origin="http://10.0.0.5")
    vstore.save(sid, v)
    assert vstore.path_for(sid).is_file()

    # Active session cannot be deleted (409).
    with pytest.raises(Conflict) as exc:
        agent_sessions.delete_session(world.core, world.actor("ana"), sid)
    assert exc.value.code == "session_active"

    # Archive hides from default listing but shows when include_archived=True.
    archived = agent_sessions.archive_session(world.core, world.actor("ana"), sid, archived=True)
    assert (archived.memory or {}).get("archived_at") is not None
    assert agent_sessions.listing(world.core, world.actor("ana"), "web").items == []
    assert [s.id for s in agent_sessions.listing(world.core, world.actor("ana"), "web", include_archived=True).items] == [sid]

    # my_approvals scopes strictly to requester inside the lab.
    with world.core.db.session() as s:
        ap_ana = Approval(lab_id="web", technique="validate_finding", target="10.0.0.5", requested_by="ana", created_at=1.0)
        ap_ben = Approval(lab_id="web", technique="validate_finding", target="10.0.0.6", requested_by="ben", created_at=2.0)
        s.add_all([ap_ana, ap_ben])
        s.flush()
    ana_aps = approvals.my_approvals(world.core, world.actor("ana"), "web")
    assert len(ana_aps.items) == 1 and ana_aps.items[0].row.requested_by == "ana"
    assert approvals.my_approvals(world.core, world.actor("vic"), "web").items == []

    # Cancelling then deleting wipes DB row AND encrypted vault file.
    agent_sessions.cancel(world.core, world.actor("ana"), sid)
    agent_sessions.delete_session(world.core, world.actor("ana"), sid)
    with pytest.raises(NotFound):
        agent_sessions.get(world.core, world.actor("ana"), sid)
    assert not vstore.path_for(sid).exists()


def test_admin_all_tools_and_viewer_mutating_override_returns_400(world):
    """Feature C mandatory test: admin gets all 8 tools.* + agent.chat unconditionally;
    editing overrides on admin -> 400; viewer allow on MUTATING_ACTIONS -> 400;
    non-admin allow on PROTECTED_ACTIONS -> 400; student allow never widens slice -> own/all;
    expired overrides are ignored."""
    root = world.actor("root")
    sam = world.actor("sam")
    vic = world.actor("vic")
    ana = world.actor("ana")

    # Admin has all 8 tools.* + agent.chat + tokens.manage unconditionally (even without LabAccess row).
    with world.core.db.session() as s:
        eff_root = permissions.effective_permissions(s, root, "web")
        caps_root = permissions.permitted_capabilities(s, root, "web")
    assert eff_root.allows("agent.chat") and eff_root.level("agent.chat") == "all"
    assert eff_root.allows("tokens.manage") and eff_root.level("tokens.manage") == "all"
    assert len(caps_root) == 8

    # Admin can open an agent session immediately without LabAccess row.
    admin_sid = agent_sessions.create(world.core, root, "web", title="Admin check").id
    assert admin_sid

    # Reject any override edit on admin accounts (400 Invalid).
    with pytest.raises(Invalid) as e_adm:
        permissions.set_user_permission(world.core, root, "root", "tools.intrusive", effect="deny")
    assert e_adm.value.code == "admin_immutable"

    # Reject allow override on MUTATING_ACTIONS for viewer (400 Invalid).
    for act in ("tools.recon", "tools.http_craft", "scans.start", "agent.chat", "findings.set_status"):
        with pytest.raises(Invalid) as e_vic:
            permissions.set_user_permission(world.core, root, "vic", act, effect="allow")
        assert e_vic.value.code == "viewer_read_only"

    # Defense-in-depth: even if a viewer allow override row were inserted directly in SQL, effective_permissions blocks it.
    with world.core.db.session() as s:
        s.add(UserPermissionOverride(
            user_id="vic", action="tools.recon", effect="allow", reason="raw sql",
            granted_by="root", granted_at=world.clock.now, expires_at=None,
        ))
    with world.core.db.session() as s:
        assert permissions.effective_permissions(s, vic, "web").level("tools.recon") == "none"
        assert permissions.permitted_capabilities(s, vic, "web") == set()

    # Reject allow override on PROTECTED_ACTIONS for non-admin (400 Invalid).
    for act in ("permissions.manage", "users.manage", "users.reset_staff", "models.manage"):
        with pytest.raises(Invalid) as e_prot:
            permissions.set_user_permission(world.core, root, "sam", act, effect="allow")
        assert e_prot.value.code == "protected_action"

    # Non-admin cannot manage overrides (403 Forbidden).
    with pytest.raises(Forbidden):
        permissions.set_user_permission(world.core, sam, "ana", "tools.recon", effect="deny")

    # Student allow override never widens "slice" -> "own"/"all".
    permissions.set_user_permission(world.core, root, "ana", "tools.recon", effect="allow", reason="explicit")
    with world.core.db.session() as s:
        assert permissions.effective_permissions(s, ana, "web").level("tools.recon") == "slice"

    # Deny override blocks immediately; clear restores; expired override is ignored.
    permissions.set_user_permission(world.core, root, "ana", "tools.http_craft", effect="deny", reason="cooldown")
    with world.core.db.session() as s:
        assert permissions.effective_permissions(s, ana, "web").level("tools.http_craft") == "none"
    permissions.clear_user_permission(world.core, root, "ana", "tools.http_craft")
    with world.core.db.session() as s:
        assert permissions.effective_permissions(s, ana, "web").level("tools.http_craft") == "slice"

    # Expired override (expires_at <= now) has no effect.
    permissions.set_user_permission(
        world.core, root, "ana", "tools.http_craft", effect="deny", expires_at=world.clock.now - 10,
    )
    with world.core.db.session() as s:
        assert permissions.effective_permissions(s, ana, "web").level("tools.http_craft") == "slice"

    # CRUD views return overrides and effective matrix; audits recorded.
    listed = permissions.list_user_permissions(world.core, root, "ana", lab_id="web")
    assert listed["effective"]["tools.recon"] == "slice"
    mine = permissions.my_permissions(world.core, ana, lab_id="web")
    assert mine["effective"]["agent.chat"] == "slice"
    with world.core.db.session() as s:
        from autopwn.db.tables import AuditEvent
        acts = set(s.scalars(select(AuditEvent.action)).all())
        assert {"user.permission_set", "user.permission_cleared"} <= acts


def test_historical_session_reports_ai_disabled_and_permission_denied(world):
    sid = session_of(world, "ana")
    world.change(LabAccess, ("web", "ana"), permissions={"ai": False})
    detail = agent_sessions.get(world.core, world.actor("ana"), sid)
    assert detail.read_only is True and detail.read_only_reason == "ai_disabled"

    world.change(LabAccess, ("web", "ana"), permissions={"ai": True})
    permissions.set_user_permission(world.core, world.actor("root"), "ana", "agent.chat", effect="deny")
    detail2 = agent_sessions.get(world.core, world.actor("ana"), sid)
    assert detail2.read_only is True and detail2.read_only_reason == "permission_denied"
    with world.core.db.session() as s:
        s.add(AgentMessage(session_id=sid, role="user", content="hi", created_at=1.0))
    assert agent_sessions.get(world.core, world.actor("ana"), sid).read_only is True
    # Restore and verify writable again.
    permissions.clear_user_permission(world.core, world.actor("root"), "ana", "agent.chat")
    detail3 = agent_sessions.get(world.core, world.actor("ana"), sid)
    assert detail3.read_only is False and detail3.read_only_reason == ""
    _ = a_plan


def test_two_lab_override_expiry_and_distinct_401_403_404_statuses(world, client, anyone):
    """F03 + F10 + F19: account-wide temporary deny spans both labs and expires cleanly while
    per-lab lab_permissions remain independent; 401/403/404 statuses stay distinct."""
    import time

    root = world.actor("root")
    sam = world.actor("sam")
    sue = world.actor("sue")
    ana = world.actor("ana")

    labs.add_member(world.core, sue, "other", "ana", slice=["10.1.0.5"])
    # Local restriction in "web" leaves "other" unaffected.
    labs.set_permissions(world.core, sam, "web", "ana", {"ai": False})
    assert client("ana").post("/api/agent/sessions", json={"lab_id": "web"}).status_code == 403
    assert client("ana").post("/api/agent/sessions", json={"lab_id": "other"}).status_code == 201

    # Account-wide temporary deny blocks BOTH labs while active (wall-clock future expiry).
    week = 7 * 86_400
    expiry = time.time() + week
    permissions.set_user_permission(
        world.core, root, "ana", "agent.chat", effect="deny", reason="cooldown", expires_at=expiry,
    )
    assert client("ana").post("/api/agent/sessions", json={"lab_id": "web"}).status_code == 403
    assert client("ana").post("/api/agent/sessions", json={"lab_id": "other"}).status_code == 403

    # Deterministic service check: past expiry restores "other" while "web" keeps local ai=False.
    with world.core.db.session() as s:
        eff_other = permissions.effective_permissions(s, ana, "other", now=expiry + 1)
        eff_web = permissions.effective_permissions(s, ana, "web", now=expiry + 1)
        assert eff_other.allows("agent.chat") is True
        assert eff_web.allows("agent.chat") is False and eff_web.sources["agent.chat"] == "lab_permissions"

    # Once the override expires on wall clock, HTTP API allows "other" and still blocks "web" locally.
    permissions.set_user_permission(
        world.core, root, "ana", "agent.chat", effect="deny", reason="cooldown", expires_at=time.time() - 1,
    )
    assert client("ana").post("/api/agent/sessions", json={"lab_id": "other"}).status_code == 201
    r_web = client("ana").post("/api/agent/sessions", json={"lab_id": "web"})
    assert r_web.status_code == 403 and r_web.json()["code"] == "not_permitted"

    # Distinct 401 (unauthenticated), 403 (forbidden action), 404 (foreign lab non-disclosure).
    assert anyone.get("/api/labs/web").status_code == 401
    assert client("vic").post("/api/labs/web/reports", json={"kind": "executive"}).status_code == 403
    assert client("vic").get("/api/labs/web/reports").status_code == 200
    assert client("sam").post("/api/labs/web/members", json={"username": "sue", "access": "supervisor"}).status_code == 403
    assert client("sue").get("/api/labs/web").status_code == 404
