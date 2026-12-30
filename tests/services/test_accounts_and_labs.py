"""Accounts, labs and their members (A3, A5, G8 to G11, S6, S15)."""
from __future__ import annotations

import pytest
from sqlalchemy import select

from autopwn.cli import main
from autopwn.db.tables import AuditEvent, FindingRow, Lab, LabAccess, LoginSession, ScanRow, User
from autopwn.services import accounts, auth, labs
from autopwn.services.accounts import NewUser
from autopwn.services.errors import Conflict, Forbidden, Invalid, NotFound, ServiceError
from tests.services.test_findings import found
from tests.world import PASSWORD


def last_event(world):
    return world.rows(select(AuditEvent).order_by(AuditEvent.seq.desc()).limit(1))[0]


# ── accounts ──

def test_a_new_account_gets_a_temporary_password_to_change(world):
    made = accounts.create(world.core, world.actor("root"), NewUser(" New.User ", "viewer", "New", "new@example.edu"))
    tokens = auth.login(world.core, "new.user", made.password)
    assert tokens.user.must_change and made.user.role == "viewer"
    assert made.password not in str(last_event(world).data)


@pytest.mark.parametrize("new,code", [
    (NewUser("ana"), "username_taken"), (NewUser("x"), "invalid_username"), (NewUser("bad name"), "invalid_username"),
    (NewUser("fine", "king"), "invalid"), (NewUser("fine", email="nope"), "invalid_email")])
def test_bad_accounts_are_refused(world, new, code):
    with pytest.raises(ServiceError) as e:
        accounts.create(world.core, world.actor("root"), new)
    assert e.value.code == code


@pytest.mark.parametrize("who", ["sam", "vic", "ana"])
def test_only_administrators_manage_accounts(world, who):
    actor = world.actor(who)
    for call in (lambda: accounts.create(world.core, actor, NewUser("someone")), lambda: accounts.listing(world.core, actor),
                 lambda: accounts.get(world.core, actor, "root"), lambda: accounts.set_active(world.core, actor, "ben", False),
                 lambda: accounts.set_role(world.core, actor, "vic", "admin"), lambda: accounts.import_students(world.core, actor, "x,y")):
        with pytest.raises(Forbidden):
            call()


def test_people_change_their_own_name_and_email_only(world):
    ana = world.actor("ana")
    assert accounts.update_profile(world.core, ana, "ana", display_name=" Ana B ", email=None).display_name == "Ana B"
    event = last_event(world)
    assert event.data["before"] == {"display_name": ""} and event.data["after"] == {"display_name": "Ana B"}
    for target, field in (("ana", "student_number"), ("ben", "display_name")):
        with pytest.raises(Forbidden):
            accounts.update_profile(world.core, ana, target, **{field: "x"})


def test_a_disabled_or_moved_account_is_signed_out(world):
    root = world.actor("root")
    auth.login(world.core, "ben", PASSWORD)
    auth.login(world.core, "vic", PASSWORD)
    accounts.set_active(world.core, root, "ben", False)
    accounts.set_role(world.core, root, "vic", "supervisor")
    assert all(s.revoked_at for s in world.rows(select(LoginSession)))
    assert last_event(world).data == {"user": "vic", "before": "viewer", "after": "supervisor"}


def test_the_last_administrator_stays(world):
    root = world.actor("root")
    for call in (lambda: accounts.set_active(world.core, root, "root", False), lambda: accounts.set_role(world.core, root, "root", "viewer")):
        with pytest.raises(Conflict):
            call()
    with pytest.raises(Invalid):
        accounts.set_role(world.core, root, "ana", "admin")             # a student never becomes staff


def test_a_supervisor_resets_only_students_who_are_all_theirs(world):
    """A5: adding somebody else's student to a lab must not be a way into the account."""
    sam = world.actor("sam")
    made = accounts.reset_password(world.core, sam, "ana")
    assert auth.login(world.core, "ana", made.password).user.must_change
    labs.add_member(world.core, sam, "web", "zed")                      # sue's student
    for target in ("zed", "vic", "sue", "root", "nobody"):
        with pytest.raises(NotFound):
            accounts.reset_password(world.core, sam, target)
    for who in ("vic", "ben"):
        with pytest.raises(Forbidden):
            accounts.reset_password(world.core, world.actor(who), "ana")
    assert accounts.reset_password(world.core, world.actor("root"), "zed").password


def test_a_reset_unlocks_and_signs_out(world):
    auth.login(world.core, "ana", PASSWORD)
    for _ in range(6):
        with pytest.raises(ServiceError):
            auth.login(world.core, "ana", "wrong-password")
    made = accounts.reset_password(world.core, world.actor("root"), "ana")
    assert all(s.revoked_at for s in world.rows(select(LoginSession)))
    auth.login(world.core, "ana", made.password)


ROSTER = "username,name,email,number,group\nnew1,New One,n1@example.edu,2026001,G1\nana,Taken\n\nbad name,x\nnew2\n"


def test_a_roster_is_imported_line_by_line(world):
    lines = {x.username: x for x in labs.import_students(world.core, world.actor("sam"), "web", "﻿" + ROSTER)}
    assert lines["new1"].password and lines["new2"].password and lines["ana"].error and lines["bad name"].error
    (user,) = world.rows(select(User).where(User.username == "new1"))
    assert (user.display_name, user.email, user.student_number, user.group_name) == ("New One", "n1@example.edu", "2026001", "G1")
    assert {m.user.username for m in labs.members(world.core, world.actor("sam"), "web")} >= {"new1", "new2"}
    assert len(accounts.import_students(world.core, world.actor("root"), "new3\nnew4")) == 2
    with pytest.raises(Invalid):
        accounts.read_roster("username\n")


def test_the_first_administrator_comes_from_the_command_line(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("AUTOPWN_DATA_DIR", str(tmp_path))
    typed = iter(["short", "short", "a-long-enough-one", "a-long-enough-one"])
    monkeypatch.setattr("autopwn.cli.getpass", lambda prompt: next(typed))
    assert main(["init", "--admin", "boss"]) == 1 and "12 characters" in capsys.readouterr().err
    assert main(["init", "--admin", "boss"]) == 0
    assert main(["reset-password", "boss"]) == 0 and "temporary password" in capsys.readouterr().out
    assert main(["reset-password", "nobody"]) == 1


def test_api_tokens_revoked_on_disable_role_change_reset_and_password_change(world):
    from autopwn.db.tables import ApiToken
    from autopwn.services import tokens

    t_ben = tokens.create(world.core, world.actor("ben"), "ben-tok")
    t_sam = tokens.create(world.core, world.actor("sam"), "sam-tok")
    t_ana = tokens.create(world.core, world.actor("ana"), "ana-tok")

    accounts.set_active(world.core, world.actor("root"), "ben", False)
    accounts.set_role(world.core, world.actor("root"), "sam", "viewer")
    accounts.reset_password(world.core, world.actor("root"), "ana")

    with world.core.db.session() as s:
        assert s.get(ApiToken, t_ben.row.id).revoked_at is not None
        assert s.get(ApiToken, t_sam.row.id).revoked_at is not None
        assert s.get(ApiToken, t_ana.row.id).revoked_at is not None

    t_vic_sup = accounts.create(world.core, world.actor("root"), NewUser("sup2", "supervisor"))
    sup_tok = auth.login(world.core, "sup2", t_vic_sup.password)
    t_sup = tokens.create(world.core, sup_tok.user, "sup2-tok")
    auth.change_password(world.core, sup_tok.user, t_vic_sup.password, "a-very-strong-new-pass-1")
    with pytest.raises(ServiceError):
        tokens.verify(world.core, t_sup.value)


# ── labs ──

RULES = {"name": " New lab ", "scope": {"in_scope": ["10.2.0.7/24", " 10.3.0.1 "], "out_of_scope": ["10.2.0.1"]},
         "roe": {"allowed": ["discovery"], "rate": "quiet"}, "exposure": "internal", "hosts": {"Web.Lab.": "10.2.0.5"},
         "window": {"days": [0], "start": "09:00", "end": "17:00", "tz": "Africa/Cairo"},
         "authorization": {"authorized_by": "Dean", "ref": "LAB-2"}}


def test_an_administrator_sets_up_a_lab(world):
    lab = labs.create(world.core, world.actor("root"), RULES)
    assert lab.name == "New lab" and lab.scope == {"in_scope": ["10.2.0.0/24", "10.3.0.1"], "out_of_scope": ["10.2.0.1"]}
    assert lab.hosts == {"web.lab": "10.2.0.5"} and lab.authorization["authorized_at"] == world.clock.now
    assert last_event(world).action == "lab.created" and last_event(world).lab_id == lab.id


@pytest.mark.parametrize("change,code", [
    ({"scope": {"in_scope": ["web.lab"]}}, "invalid_scope"), ({"roe": {"allowed": ["explode"]}}, "invalid_rules"),
    ({"window": {"days": [], "start": "9", "end": "17:00"}}, "invalid_window"), ({"hosts": {"web": "10.0.0.0/24"}}, "invalid_hosts"),
    ({"hosts": {"a b": "10.0.0.5"}}, "invalid_hosts"), ({"authorization": {"authorized_by": "Dean"}}, "invalid_authorization"),
    ({"authorization": {"authorized_by": "D", "ref": "r", "doc_sha256": "x"}}, "invalid_authorization"), ({"exposure": "space"}, "invalid"),
    ({"name": "OTHER lab"}, "name_taken"), ({"name": " "}, "invalid"), ({"owner_id": "sam"}, "invalid")])
def test_bad_rules_are_refused_and_nothing_changes(world, change, code):
    with pytest.raises(ServiceError) as e:
        labs.update(world.core, world.actor("root"), "web", change)
    assert e.value.code == code and labs.get(world.core, world.actor("root"), "web").lab.name == "Web lab"


def test_the_trail_keeps_the_old_and_the_new_rules(world):
    """S6."""
    labs.update(world.core, world.actor("root"), "web", {"hosts": {}, "locked": True})
    assert last_event(world).data == {"before": {"hosts": {"web.lab": "10.0.0.5", "router.lab": "10.0.0.1"}, "locked": False},
                                      "after": {"hosts": {}, "locked": True}}


def test_changing_the_exposure_ranks_the_findings_again(world):
    found(world, "ana", ("10.0.0.5", 80, 10.0))
    labs.update(world.core, world.actor("root"), "web", {"exposure": "isolated"})
    assert world.rows(select(FindingRow.risk_score)) == [4.0]


@pytest.mark.parametrize("who", ["sam", "vic", "ana"])
def test_the_rules_are_the_administrators(world, who):
    """G8, G10."""
    actor = world.actor(who)
    for call in (lambda: labs.create(world.core, actor, RULES), lambda: labs.delete(world.core, actor, "web"),
                 lambda: labs.update(world.core, actor, "web", {"scope": {"in_scope": ["0.0.0.0/0"]}})):
        with pytest.raises(Forbidden):
            call()


def test_everyone_sees_their_own_labs(world):
    """L3."""
    def names(who):
        return [v.lab.id for v in labs.listing(world.core, world.actor(who))]
    assert names("root") == ["other", "web"] and names("sam") == names("vic") == names("ana") == ["web"] and names("zed") == ["other"]
    with pytest.raises(NotFound):
        labs.get(world.core, world.actor("zed"), "web")


def test_deleting_a_lab_takes_its_work_but_not_its_trail(world):
    found(world, "ana", ("10.0.0.5", 80, 5.0))
    world.change(ScanRow, "s1-ana", status="running")
    with pytest.raises(Conflict):
        labs.delete(world.core, world.actor("root"), "web")
    world.change(ScanRow, "s1-ana", status="completed")
    labs.delete(world.core, world.actor("root"), "web")
    assert world.rows(select(Lab.id)) == ["other"] and world.rows(select(FindingRow)) == []
    assert last_event(world).action == "lab.deleted" and last_event(world).data["before"]["name"] == "Web lab"


def test_clear_authorization_audits_and_requires_admin(world):
    for who in ("sam", "vic", "ana"):
        with pytest.raises(Forbidden):
            labs.clear_authorization(world.core, world.actor(who), "web")
    with pytest.raises(NotFound):
        labs.clear_authorization(world.core, world.actor("zed"), "web")

    old_auth = labs.get(world.core, world.actor("root"), "web").lab.authorization
    assert old_auth is not None
    cleared = labs.clear_authorization(world.core, world.actor("root"), "web")
    assert cleared.authorization is None
    assert labs.get(world.core, world.actor("root"), "web").lab.authorization is None
    ev = last_event(world)
    assert ev.action == "lab.authorization_cleared" and ev.lab_id == "web" and ev.data == {"before": old_auth}


@pytest.mark.parametrize("values", [
    {"name": "Empty", "scope": {"in_scope": [], "out_of_scope": []}, "roe": {}},
    {"name": "NoScope", "roe": {}},
])
def test_create_lab_rejects_empty_in_scope(world, values):
    with pytest.raises(Invalid) as exc:
        labs.create(world.core, world.actor("root"), values)
    assert exc.value.code == "empty_scope"


@pytest.mark.parametrize("field,code", [("scope", "invalid_scope"), ("roe", "invalid_rules"), ("hosts", "invalid_hosts")])
def test_update_rejects_null_scope_roe_or_hosts(world, field, code):
    with pytest.raises(Invalid) as exc:
        labs.update(world.core, world.actor("root"), "web", {field: None})
    assert exc.value.code == code


def test_deleting_a_lab_blocked_by_active_tool_runs_and_sessions(world):
    from autopwn.db.tables import AgentSession, ToolRun

    root = world.actor("root")
    with world.core.db.session() as s:
        run = ToolRun(lab_id="web", owner_id="ana", tool="nmap_scan", klass="touch", status="queued")
        s.add(run)
        s.flush()
        run_id = run.id
    for status in ("queued", "running", "awaiting_approval"):
        world.change(ToolRun, run_id, status=status)
        with pytest.raises(Conflict) as exc:
            labs.delete(world.core, root, "web")
        assert exc.value.code == "lab_busy"
    world.change(ToolRun, run_id, status="completed")

    with world.core.db.session() as s:
        sess = AgentSession(lab_id="web", owner_id="ana", status="running")
        s.add(sess)
        s.flush()
        sess_id = sess.id
    for status in ("running", "awaiting_approval"):
        world.change(AgentSession, sess_id, status=status)
        with pytest.raises(Conflict) as exc:
            labs.delete(world.core, root, "web")
        assert exc.value.code == "lab_busy"
    world.change(AgentSession, sess_id, status="waiting_user")
    labs.delete(world.core, root, "web")
    assert world.rows(select(Lab.id)) == ["other"] and last_event(world).action == "lab.deleted"


# ── members ──

def test_members_are_listed_with_their_work(world):
    found(world, "ana", ("10.0.0.5", 80, 5.0), ("10.0.0.5", 21, 5.0))
    people = {m.user.username: m for m in labs.members(world.core, world.actor("sam"), "web")}
    assert set(people) == {"sam", "vic", "ana", "ben"} and (people["ana"].scans, people["ana"].findings) == (1, 2)
    for who in ("vic", "ana"):
        with pytest.raises(Forbidden):
            labs.members(world.core, world.actor(who), "web")


def test_a_supervisor_adds_students_and_an_administrator_anyone(world):
    sam, root = world.actor("sam"), world.actor("root")
    member = labs.add_member(world.core, sam, "web", "ZED", permissions={"validation": "off"}, slice=["10.0.0.9"])
    assert member.slice == ["10.0.0.9"] and member.permissions.validation == "off"
    with pytest.raises(Conflict):
        labs.add_member(world.core, sam, "web", "zed")
    with pytest.raises(Forbidden):
        labs.add_member(world.core, sam, "web", "sue", "supervisor")
    labs.add_member(world.core, root, "web", "sue", "supervisor")
    labs.add_member(world.core, root, "other", "vic", "viewer")
    for username, access in (("ana", "supervisor"), ("vic", "supervisor"), ("sam", "student"), ("ana", "owner")):
        with pytest.raises((Invalid, Conflict)):
            labs.add_member(world.core, root, "other", username, access)


def test_a_new_student_starts_isolated_by_default_and_respects_lab_policy(world):
    member, made = labs.create_student(world.core, world.actor("sam"), "web", NewUser("fresh"))
    assert member.slice == [] and member.permissions.ai and auth.login(world.core, "fresh", made.password)
    with pytest.raises(Forbidden):
        labs.create_student(world.core, world.actor("sam"), "web", NewUser("boss", "admin"))
    assert world.rows(select(User.id).where(User.username == "boss")) == []

    # When admin explicitly opts a lab into lab_scope policy, new students inherit in_scope unless overridden.
    labs.update(world.core, world.actor("root"), "web", {"roe": {"student_slice_policy": "lab_scope"}})
    shared, _ = labs.create_student(world.core, world.actor("sam"), "web", NewUser("fresh2"))
    assert shared.slice == ["10.0.0.0/24"]
    explicit_empty, _ = labs.create_student(world.core, world.actor("sam"), "web", NewUser("fresh3"), slice=[])
    assert explicit_empty.slice == []


def test_permissions_and_slice_are_changed_with_their_history(world):
    sam = world.actor("sam")
    labs.set_permissions(world.core, sam, "web", "ana", {"ai": False})
    assert last_event(world).data == {"user": "ana", "before": {"ai": True}, "after": {"ai": False}}
    assert labs.set_slice(world.core, sam, "web", "ana", ["10.0.0.9", "10.0.0.9"]).slice == ["10.0.0.9"]
    with pytest.raises(Invalid) as e:                                   # A3
        labs.set_slice(world.core, sam, "web", "ana", ["10.0.1.5"])
    assert e.value.code == "outside_scope"
    with pytest.raises(Invalid):
        labs.set_permissions(world.core, sam, "web", "ana", {"admin": True})
    with pytest.raises(Forbidden):
        labs.set_permissions(world.core, sam, "web", "vic", {"ai": False})
    with pytest.raises(NotFound):
        labs.set_slice(world.core, sam, "web", "zed", [])
    with pytest.raises(NotFound):
        labs.set_slice(world.core, world.actor("sue"), "web", "ana", [])


def test_removing_a_member_keeps_their_findings(world):
    found(world, "ana", ("10.0.0.5", 80, 5.0))
    labs.remove_member(world.core, world.actor("sam"), "web", "ana")
    assert world.rows(select(LabAccess).where(LabAccess.user_id == "ana")) == [] and len(world.rows(select(FindingRow))) == 1
    with pytest.raises(Forbidden):
        labs.remove_member(world.core, world.actor("sam"), "web", "vic")


def test_lab_catalog_single_query_and_concurrent_approve_locked(world):
    """labs.catalog() runs a single joined query (zero supervisor N+1), join_requests validates status,
    and approve_request/reject_request lock the LabRequest row with FOR UPDATE."""
    import inspect

    from sqlalchemy import event

    # Add extra labs so N+1 would execute >= 1 query per lab.
    root = world.actor("root")
    for idx in range(5):
        labs.create(world.core, root, {
            "name": f"Extra lab {idx}",
            "scope": {"in_scope": [f"10.{10 + idx}.0.0/24"], "out_of_scope": []},
            "roe": {"allowed": ["discovery"], "rate": "balanced"},
        })

    queries: list[str] = []

    def _capture(_conn, _cursor, statement, _params, _ctx, _many):
        if statement.lstrip().upper().startswith("SELECT"):
            queries.append(statement)

    event.listen(world.core.db.engine, "before_cursor_execute", _capture)
    try:
        cat = labs.catalog(world.core, world.actor("zed"))
    finally:
        event.remove(world.core.db.engine, "before_cursor_execute", _capture)
    assert len(cat) == 7
    assert len(queries) == 1, f"expected 1 SELECT query, got {len(queries)}: {queries}"
    by_id = {c.lab_id: c for c in cat}
    assert by_id["web"].supervisor == "sam" and by_id["other"].status == "member"

    # Invalid status rejected.
    with pytest.raises(Invalid) as exc:
        labs.join_requests(world.core, root, status="bogus")
    assert exc.value.code == "invalid_status"
    assert labs.join_requests(world.core, root, status="") == []

    # approve_request / reject_request lock LabRequest row with FOR UPDATE.
    assert "with_for_update" in inspect.getsource(labs.approve_request)
    assert "with_for_update" in inspect.getsource(labs.reject_request)
    labs.request_to_join(world.core, world.actor("zed"), "web", "let me in")
    assert labs.approve_request(world.core, root, "web", "zed").status == "approved"
    with pytest.raises(Conflict):
        labs.approve_request(world.core, root, "web", "zed")
    with pytest.raises(Conflict):
        labs.reject_request(world.core, root, "web", "zed")
