"""Lab access requests: a student asks to join, an admin approves (creating a membership) or
rejects. A lab_access row still means membership; a request grants nothing by itself."""
from __future__ import annotations

import pytest
from sqlalchemy import select

from autopwn.db.tables import AuditEvent, LabAccess, LabRequest, User
from autopwn.services import labs
from autopwn.services.core import Actor
from autopwn.services.errors import Conflict, Forbidden, NotFound
from autopwn.services.security import hash_password


def test_a_student_requests_a_lab_and_it_is_pending(world):
    view = labs.request_to_join(world.core, world.actor("zed"), "web", note="please let me in")
    assert view.lab_id == "web" and view.status == "pending"
    (row,) = world.rows(select(LabRequest))
    assert row.user_id == "zed" and row.status == "pending" and row.note == "please let me in"


def test_the_catalog_shows_my_status_and_never_leaks_scope(world):
    labs.request_to_join(world.core, world.actor("zed"), "web")
    cat = {c.lab_id: c for c in labs.catalog(world.core, world.actor("zed"))}
    assert set(cat) == {"web", "other"}
    assert cat["web"].status == "pending"      # zed asked to join web
    assert cat["other"].status == "member"     # zed is already in other
    assert cat["web"].name == "Web lab"
    for field in ("scope", "hosts", "authorization", "roe", "assets"):
        assert not hasattr(cat["web"], field)


def test_requesting_a_lab_you_already_belong_to_conflicts(world):
    with pytest.raises(Conflict):
        labs.request_to_join(world.core, world.actor("ana"), "web")  # ana is a student of web


def test_requesting_an_unknown_lab_is_not_found(world):
    with pytest.raises(NotFound):
        labs.request_to_join(world.core, world.actor("zed"), "ghost")


def test_only_a_student_may_request(world):
    for who in ("root", "sam", "vic"):  # admin, supervisor, viewer
        with pytest.raises(Forbidden):
            labs.request_to_join(world.core, world.actor(who), "web")


def test_an_admin_approve_creates_an_isolated_student_membership_by_default(world):
    labs.request_to_join(world.core, world.actor("zed"), "web")
    view = labs.approve_request(world.core, world.actor("root"), "web", "zed")
    assert view.status == "approved"
    member = world.rows(select(LabAccess).where(LabAccess.lab_id == "web", LabAccess.user_id == "zed"))
    assert len(member) == 1
    row = member[0]
    assert row.access == "student" and row.slice == []                   # isolated by default until assigned
    assert row.permissions["ai"] is True and row.permissions["validation"] == "approval"
    actions = {e.action for e in world.rows(select(AuditEvent))}
    assert {"request.approved", "member.added"} <= actions


def test_an_admin_approve_honors_lab_scope_policy(world):
    labs.update(world.core, world.actor("root"), "web", {"roe": {"student_slice_policy": "lab_scope"}})
    labs.request_to_join(world.core, world.actor("zed"), "web")
    view = labs.approve_request(world.core, world.actor("root"), "web", "zed")
    assert view.status == "approved"
    (row,) = world.rows(select(LabAccess).where(LabAccess.lab_id == "web", LabAccess.user_id == "zed"))
    assert row.slice == ["10.0.0.0/24"]


def test_a_reject_grants_no_membership(world):
    labs.request_to_join(world.core, world.actor("zed"), "web")
    view = labs.reject_request(world.core, world.actor("root"), "web", "zed")
    assert view.status == "rejected"
    assert world.rows(select(LabAccess).where(LabAccess.lab_id == "web", LabAccess.user_id == "zed")) == []
    assert "request.rejected" in {e.action for e in world.rows(select(AuditEvent))}


def test_only_an_admin_decides(world):
    labs.request_to_join(world.core, world.actor("zed"), "web")
    for who in ("sam", "vic", "ana"):  # supervisor, viewer, student
        with pytest.raises(Forbidden):
            labs.approve_request(world.core, world.actor(who), "web", "zed")
        with pytest.raises(Forbidden):
            labs.reject_request(world.core, world.actor(who), "web", "zed")


def test_a_rejected_student_may_request_again(world):
    labs.request_to_join(world.core, world.actor("zed"), "web")
    labs.reject_request(world.core, world.actor("root"), "web", "zed")
    view = labs.request_to_join(world.core, world.actor("zed"), "web")
    assert view.status == "pending"
    assert len(world.rows(select(LabRequest))) == 1  # the one row flipped back, not a second


def test_an_admin_sees_the_pending_requests_across_labs(world):
    labs.request_to_join(world.core, world.actor("zed"), "web")
    labs.request_to_join(world.core, world.actor("ana"), "other")
    reqs = labs.join_requests(world.core, world.actor("root"))
    assert {(r.lab_id, r.user) for r in reqs} == {("web", "zed"), ("other", "ana")}
    assert all(r.status == "pending" for r in reqs)


def test_the_view_shows_the_username_but_keys_on_the_id(world):
    # On the VM a user's id is a hex string, not their username (the test world makes them equal).
    with world.core.db.session() as s:
        s.add(User(id="u-hex-1", username="mohab", role="student", password_hash=hash_password("x")))
    mohab = Actor("u-hex-1", "mohab", "student", session_id="login", ip="10.9.9.9")
    view = labs.request_to_join(world.core, mohab, "web")
    assert view.user == "u-hex-1"      # the membership key and the approve/reject path param
    assert view.username == "mohab"    # what the admin's inbox shows
    (jr,) = labs.join_requests(world.core, world.actor("root"))
    assert jr.user == "u-hex-1" and jr.username == "mohab"
    done = labs.approve_request(world.core, world.actor("root"), "web", "u-hex-1")
    assert done.status == "approved" and done.user == "u-hex-1" and done.username == "mohab"


def test_approve_and_reject_enforce_pending_state_and_slice_narrowing(world):
    labs.request_to_join(world.core, world.actor("zed"), "web")
    labs.approve_request(world.core, world.actor("root"), "web", "zed", slice=["10.0.0.5"])
    (member,) = world.rows(select(LabAccess).where(LabAccess.lab_id == "web", LabAccess.user_id == "zed"))
    assert member.slice == ["10.0.0.5"]

    with pytest.raises(Conflict):
        labs.reject_request(world.core, world.actor("root"), "web", "zed")
    with pytest.raises(Conflict):
        labs.approve_request(world.core, world.actor("root"), "web", "zed")
