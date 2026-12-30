"""F01 student slice isolation, per-lab policy, and fail-closed read-only enforcement tests."""
from __future__ import annotations

import pytest
from sqlalchemy import select

from autopwn.db.tables import AgentSession, Approval, LabAccess, ScanRow, ToolRun
from autopwn.services import agent_sessions, labs, permissions, scans, tool_runs
from autopwn.services.accounts import NewUser
from autopwn.services.errors import Conflict, Forbidden
from tests.services.test_agent import NO_DNS, running


def test_two_labs_different_policies_cover_manual_csv_and_join_request(world):
    root = world.actor("root")
    sam = world.actor("sam")
    sue = world.actor("sue")

    # Lab "web" keeps default isolated policy; lab "other" opts into lab_scope.
    labs.update(world.core, root, "other", {"roe": {"student_slice_policy": "lab_scope"}})

    # 1. Manual add without explicit slice.
    m_web = labs.add_member(world.core, sam, "web", "zed")
    m_other = labs.add_member(world.core, sue, "other", "ana")
    assert m_web.slice == []
    assert m_other.slice == ["10.1.0.0/24"]

    # Explicit empty slice is respected even in lab_scope lab.
    m_explicit = labs.add_member(world.core, sue, "other", "ben", slice=[])
    assert m_explicit.slice == []

    # 2. CSV roster import follows lab policy and keeps legacy per-row independent behavior.
    web_lines = {x.username: x for x in labs.import_students(world.core, sam, "web", "u_iso1,Iso One\nana,Duplicate\n")}
    other_lines = {x.username: x for x in labs.import_students(world.core, sue, "other", "u_shr1,Shared One\n")}
    assert web_lines["u_iso1"].password and web_lines["ana"].error
    assert other_lines["u_shr1"].password
    web_members = {m.user.username: m for m in labs.members(world.core, sam, "web")}
    other_members = {m.user.username: m for m in labs.members(world.core, sue, "other")}
    assert web_members["u_iso1"].slice == []
    assert other_members["u_shr1"].slice == ["10.1.0.0/24"]

    # 3. Join request approval follows lab policy; assigning slice in one lab never alters another.
    labs.create_student(world.core, sam, "web", NewUser("req_stu"), slice=["10.0.0.5"])
    labs.request_to_join(world.core, world.actor("root") if False else _student_actor(world, "req_stu"), "other")
    labs.approve_request(world.core, root, "other", _user_id(world, "req_stu"))
    uid = _user_id(world, "req_stu")
    (web_row,) = world.rows(select(LabAccess).where(LabAccess.lab_id == "web", LabAccess.user_id == uid))
    (other_row,) = world.rows(select(LabAccess).where(LabAccess.lab_id == "other", LabAccess.user_id == uid))
    assert web_row.slice == ["10.0.0.5"] and other_row.slice == ["10.1.0.0/24"]

    # Changing slice in "web" never affects "other".
    labs.set_slice(world.core, sam, "web", uid, ["10.0.0.6"])
    (other_after,) = world.rows(select(LabAccess).where(LabAccess.lab_id == "other", LabAccess.user_id == uid))
    assert other_after.slice == ["10.1.0.0/24"]


def _user_id(world, username: str) -> str:
    from autopwn.db.tables import User
    (uid,) = world.rows(select(User.id).where(User.username == username))
    return uid


def _student_actor(world, username: str):
    from autopwn.services.core import Actor
    uid = _user_id(world, username)
    return Actor(uid, username, "student", session_id="login", ip="10.9.9.9")


def test_empty_slice_enforces_read_only_per_lab_even_over_allow_overrides(world):
    root = world.actor("root")
    sam = world.actor("sam")
    sue = world.actor("sue")
    ana = world.actor("ana")

    # Put ana in both labs: "web" (existing slice) and "other" (assigned slice).
    labs.add_member(world.core, sue, "other", "ana", slice=["10.1.0.5"])
    sid_web = running(world, "ana", tool="http_request", targets=["10.0.0.5"])
    run_web = tool_runs.submit(
        world.core, ana, sid_web, "http_request", {"targets": ["10.0.0.5"], "path": "/"}, resolver=NO_DNS,
    )
    with world.core.db.session() as s:
        ap = Approval(
            lab_id="web", tool_run_id=run_web.id, technique="validate_finding",
            target="10.0.0.5", requested_by="ana", status="pending", created_at=world.clock.now,
        )
        s.add(ap)
        s.flush()
        ap_id = ap.id

    # Admin grants global allow override on agent.chat and scans.start — must NOT bypass empty slice.
    permissions.set_user_permission(world.core, root, "ana", "agent.chat", effect="allow")
    permissions.set_user_permission(world.core, root, "ana", "scans.start", effect="allow")

    # Clear ana's slice in "web" -> halts active session/run/approval and switches "web" to read-only.
    labs.set_slice(world.core, sam, "web", "ana", [])
    with world.core.db.session() as s:
        assert s.get(AgentSession, sid_web).status == "idle"
        assert s.get(ToolRun, run_web.id).status == "cancelled"
        assert s.get(Approval, ap_id).status == "expired"

    # Reading own history in "web" works and reports no_slice_assigned; classmate's data stays hidden.
    detail = agent_sessions.get(world.core, ana, sid_web)
    assert detail.read_only is True and detail.read_only_reason == "no_slice_assigned"
    assert [s.id for s in agent_sessions.listing(world.core, ana, "web").items] == [sid_web]
    # An empty-slice student with zero sessions in a lab can also list cleanly (empty page).
    labs.add_member(world.core, sam, "web", "zed")
    assert agent_sessions.listing(world.core, world.actor("zed"), "web").items == []

    # All mutations in "web" fail closed with 403 no_slice_assigned (even from pre-opened session).
    for fn in (
        lambda: agent_sessions.create(world.core, ana, "web"),
        lambda: agent_sessions.send(world.core, ana, sid_web, "still open tab"),
        lambda: agent_sessions.update_session(world.core, ana, sid_web, title="Renamed"),
        lambda: agent_sessions.upload_attachment(world.core, ana, sid_web, b"\x89PNG\r\n\x1a\n", "a.png"),
        lambda: scans.request(world.core, ana, scans.ScanRequest("web", ["10.0.0.5"]), resolver=NO_DNS),
    ):
        with pytest.raises(Forbidden) as exc:
            fn()
        assert exc.value.code == "no_slice_assigned"

    # Meanwhile "other" lab remains fully writable for ana.
    sid_other = agent_sessions.create(world.core, ana, "other")
    assert sid_other.lab_id == "other"

    # Account-wide deny override + lab_permissions ai=False remain respected after slice is reassigned.
    labs.set_permissions(world.core, sam, "web", "ana", {"ai": False})
    labs.set_slice(world.core, sam, "web", "ana", ["10.0.0.5"])
    detail_ai_off = agent_sessions.get(world.core, ana, sid_web)
    assert detail_ai_off.read_only is True and detail_ai_off.read_only_reason == "ai_disabled"

    # Re-enable ai in lab -> writable again.
    labs.set_permissions(world.core, sam, "web", "ana", {"ai": True})
    assert agent_sessions.get(world.core, ana, sid_web).read_only is False


def test_full_exclusion_by_lab_rules_triggers_read_only_and_partial_keeps_remaining(world):
    root = world.actor("root")
    ana = world.actor("ana")
    sid = running(world, "ana", tool="http_request", targets=["10.0.0.5"])
    with world.core.db.session() as s:
        s.add(ScanRow(id="scan-ana-live", lab_id="web", requested_by="ana", status="queued", targets_requested=["10.0.0.5"]))

    # Exclude only 10.0.0.5: ana still has 10.0.0.6, so session stays writable while 10.0.0.5 is denied.
    labs.update(world.core, root, "web", {"scope": {"in_scope": ["10.0.0.0/24"], "out_of_scope": ["10.0.0.1", "10.0.0.5"]}})
    assert agent_sessions.get(world.core, ana, sid).read_only is False
    with pytest.raises(Forbidden):
        scans.request(world.core, ana, scans.ScanRequest("web", ["10.0.0.5"]), resolver=NO_DNS)

    # Exclude 10.0.0.6 too: all saved addresses are now excluded -> immediate read-only + active work halted.
    labs.update(world.core, root, "web", {"scope": {"in_scope": ["10.0.0.0/24"], "out_of_scope": ["10.0.0.1", "10.0.0.5", "10.0.0.6"]}})
    detail = agent_sessions.get(world.core, ana, sid)
    assert detail.read_only is True and detail.read_only_reason == "no_slice_assigned"
    with world.core.db.session() as s:
        assert s.get(AgentSession, sid).status == "idle"
        assert s.get(ScanRow, "scan-ana-live").status == "cancelled"
    with pytest.raises(Forbidden) as exc:
        agent_sessions.send(world.core, ana, sid, "try anyway")
    assert exc.value.code == "no_slice_assigned"


def test_individual_set_slice_rejects_stale_expected_slice(world):
    sam = world.actor("sam")
    labs.set_slice(world.core, sam, "web", "ana", ["10.0.0.5"], expected_slice=["10.0.0.5", "10.0.0.6"])
    with pytest.raises(Conflict) as exc:
        labs.set_slice(world.core, sam, "web", "ana", ["10.0.0.9"], expected_slice=["10.0.0.5", "10.0.0.6"])
    assert exc.value.code == "slice_changed"
