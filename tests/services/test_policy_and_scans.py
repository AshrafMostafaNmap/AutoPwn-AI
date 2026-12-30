"""The gate in front of every target, and asking for a scan (A2, A3, D6, L2, R1, R12, R13, S12, S15)."""
from __future__ import annotations

import threading

import pytest
from sqlalchemy import select

from autopwn.db.tables import Approval, AuditEvent, Lab, LabAccess, ScanRow, User
from autopwn.services import policy, scans
from autopwn.services.access import MATRIX, ROLES, Permissions
from autopwn.services.errors import Conflict, Forbidden, Invalid, NotFound, ServiceError, TooMany
from autopwn.services.scans import ScanRequest
from tests.conftest import spec


def ask(world, who, *targets, lab="web", resolver=lambda name: [], **kw):
    return scans.request(world.core, world.actor(who), ScanRequest(lab, list(targets), **kw), resolver=resolver)


def refused(world, who, *targets, **kw):
    with pytest.raises(ServiceError) as e:
        ask(world, who, *targets, **kw)
    return e.value.code


def test_the_matrix_is_the_documented_one():
    assert {a["action"]: tuple(a[r] for r in ROLES) for a in spec("rbac")["actions"]} == MATRIX


def test_a_scan_is_recorded_queued_and_audited_with_its_targets(world):
    scan = ask(world, "ana", "http://web.lab:8080/login", "10.0.0.6")
    assert scan.status == "queued" and world.queue.sent == [("autopwn.scan", scan.id)]
    assert scan.targets_resolved == {"http://web.lab:8080/login": ["10.0.0.5"], "10.0.0.6": ["10.0.0.6"]}
    assert scan.techniques == ["discovery", "port_scan", "vuln_scan", "web", "validation"]
    (event,) = world.rows(select(AuditEvent))
    assert (event.action, event.actor, event.lab_id, event.ip) == ("scan.requested", "ana", "web", "10.9.9.9")
    assert event.data["targets"] == ["http://web.lab:8080/login", "10.0.0.6"]
    assert event.data["addresses"] == ["10.0.0.5", "10.0.0.6"]


def test_names_are_resolved_once_from_the_lab_first(world):
    """R1, G26: a name in the lab's hosts table is never looked up in DNS."""
    asked = []

    def resolver(name):
        asked.append(name)
        return ["10.0.0.9"]
    scan = ask(world, "sam", "WEB.lab", "db.lab", resolver=resolver)
    assert scan.targets_resolved == {"WEB.lab": ["10.0.0.5"], "db.lab": ["10.0.0.9"]} and asked == ["db.lab"]


@pytest.mark.parametrize("who,targets,code", [
    ("sam", ["10.0.1.5"], "out_of_scope"), ("sam", ["10.0.0.1"], "out_of_scope"), ("sam", ["router.lab"], "out_of_scope"),
    ("sam", ["evil.example"], "out_of_scope"), ("sam", ["gone.example"], "unknown_host"),
    ("sam", ["10.0.0.5", "8.8.8.8"], "out_of_scope"), ("ana", ["10.0.0.7"], "out_of_scope"),
    ("ana", ["10.0.0.0/24"], "out_of_scope"), ("sam", ["-oN/tmp/x"], "invalid_target"),
    ("sam", ["10.0.0.5 --script x"], "invalid_target"), ("sam", [], "invalid_target"),
    ("sam", [f"10.0.0.{i}" for i in range(2, 67)], "invalid_target")])
def test_bad_targets_are_refused_and_the_refusal_is_recorded(world, who, targets, code):
    """A2, A3, A9, D6. evil.example has one address inside the scope and one outside: one is enough."""
    found = {"evil.example": ["10.0.0.5", "8.8.8.8"]}
    assert refused(world, who, *targets, resolver=lambda name: found.get(name, [])) == code
    assert world.queue.sent == [] and world.rows(select(ScanRow)) == []
    (event,) = world.rows(select(AuditEvent))
    assert event.action == "scan.refused" and event.data["targets"] == targets and event.data["reason"]


def test_a_range_around_an_exclusion_may_be_scanned(world):
    assert ask(world, "sam", "10.0.0.0/24").targets_resolved == {"10.0.0.0/24": ["10.0.0.0/24"]}


WEEKDAYS = {"days": [0, 1, 2, 3, 4], "start": "09:00", "end": "17:00", "tz": "UTC"}


@pytest.mark.parametrize("table,key,change,code", [
    (Lab, "web", {"authorization": None}, "no_authorization"), (Lab, "web", {"locked": True}, "lab_locked"),
    (Lab, "web", {"roe": {"allowed": ["discovery", "port_scan"]}}, "not_allowed"),
    (Lab, "web", {"window": WEEKDAYS}, "window_closed"),
    (LabAccess, ("web", "ana"), {"permissions": {"vuln_scan": False}}, "not_permitted"),
    (LabAccess, ("web", "ana"), {"slice": []}, "no_slice_assigned"),
    (LabAccess, ("web", "ana"), {"slice": ["10.0.0.6"]}, "out_of_scope"),
    (User, "ana", {"active": False}, "inactive")])
def test_the_chain_stops_at_the_first_refusal(world, table, key, change, code):
    """S15 and 01 section 4. It is Saturday."""
    world.change(table, key, **change)
    assert refused(world, "ana", "10.0.0.5", techniques=["discovery", "port_scan", "vuln_scan"]) == code


def test_without_a_choice_a_scan_uses_what_is_allowed(world):
    world.change(Lab, "web", roe={"allowed": ["discovery", "port_scan", "vuln_scan"]})
    world.change(LabAccess, ("web", "ana"), permissions={"vuln_scan": False})
    assert ask(world, "ana", "10.0.0.5").techniques == ["discovery", "port_scan"]


def test_web_technique_is_accepted_and_respects_permissions(world):
    scan = ask(world, "ana", "10.0.0.5", techniques=["web"])
    assert scan.techniques == ["web"]
    world.change(LabAccess, ("web", "ana"), permissions={"web": False})
    assert refused(world, "ana", "10.0.0.5", techniques=["web"]) == "not_permitted"


def test_the_rate_never_goes_above_the_labs(world):
    world.change(Lab, "web", roe={"rate": "quiet"})
    assert refused(world, "sam", "10.0.0.5", rate_profile="balanced") == "rate_not_allowed"
    assert ask(world, "sam", "10.0.0.5", rate_profile="quiet").rate_profile == "quiet"
    assert refused(world, "sam", "10.0.0.5", rate_profile="ludicrous") == "rate_not_allowed"


def test_who_may_start_a_scan(world):
    assert refused(world, "vic", "10.0.0.5") == "forbidden"
    for outsider in ("sue", "zed"):
        with pytest.raises(NotFound):
            ask(world, outsider, "10.0.0.5")
    with pytest.raises(NotFound):
        ask(world, "root", "10.0.0.5", lab="nope")
    assert ask(world, "root", "10.0.0.5")


def test_an_account_is_never_more_than_its_role(world):
    world.change(LabAccess, ("web", "vic"), access="supervisor")
    assert refused(world, "vic", "10.0.0.5") == "forbidden"


def test_a_student_has_one_scan_running_and_one_waiting(world):
    """R13. Staff have no such limit."""
    first = ask(world, "ana", "10.0.0.5")
    with pytest.raises(TooMany):
        ask(world, "ana", "10.0.0.5")
    world.change(ScanRow, first.id, status="running")
    ask(world, "ana", "10.0.0.5")
    assert refused(world, "ana", "10.0.0.5") == "scan_limit"
    ask(world, "ben", "10.0.0.5")
    for _ in range(4):
        ask(world, "sam", "10.0.0.5")


@pytest.mark.pg
def test_the_limit_holds_for_requests_at_the_same_time(world):
    if world.core.db.engine.dialect.name != "postgresql":
        pytest.skip("needs row locks")
    results = []

    def work():
        try:
            results.append(ask(world, "ana", "10.0.0.5").id)
        except TooMany:
            pass
    threads = [threading.Thread(target=work) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(results) == 1


def test_a_queue_that_is_down_fails_the_scan_instead_of_losing_it(world):
    world.queue.down = True
    assert refused(world, "sam", "10.0.0.5") == "queue_unavailable"
    (scan,) = world.rows(select(ScanRow))
    assert scan.status == "failed" and "queue" in scan.error


def test_students_see_only_their_own_scans(world):
    mine, theirs = ask(world, "ana", "10.0.0.5"), ask(world, "ben", "10.0.0.5")
    assert [x.id for x in scans.listing(world.core, world.actor("ana"), "web").items] == [mine.id]
    assert {x.id for x in scans.listing(world.core, world.actor("vic"), "web").items} == {mine.id, theirs.id}
    for who, scan in (("ana", theirs), ("zed", mine), ("sue", mine)):
        with pytest.raises(NotFound):
            scans.get(world.core, world.actor(who), scan.id)


def test_cancelling(world):
    """S12: a scan waiting for an approval holds no worker, so it ends at once and its questions with it."""
    scan = ask(world, "ana", "10.0.0.5")
    with world.core.db.session() as s:
        s.add(Approval(lab_id="web", scan_id=scan.id, technique="anonymous-ftp", target="10.0.0.5", requested_by="ana"))
    with pytest.raises(NotFound):
        scans.cancel(world.core, world.actor("ben"), scan.id)
    with pytest.raises(Forbidden):
        scans.cancel(world.core, world.actor("vic"), scan.id)
    world.change(ScanRow, scan.id, status="awaiting_approval")
    assert scans.cancel(world.core, world.actor("ana"), scan.id).status == "cancelled"
    assert [a.status for a in world.rows(select(Approval))] == ["expired"]
    with pytest.raises(Conflict):
        scans.cancel(world.core, world.actor("ana"), scan.id)
    running = ask(world, "ana", "10.0.0.5")
    world.change(ScanRow, running.id, status="running")
    stopped = scans.cancel(world.core, world.actor("sam"), running.id)
    assert stopped.status == "running" and stopped.cancel_requested                     # its worker ends it


@pytest.mark.parametrize("bad", [{"root": True}, {"validation": "maybe"}, {"token_budget": -1}, {"token_budget": True},
                                 {"web": "yes"}])
def test_permissions_are_checked(bad):
    with pytest.raises(Invalid):
        Permissions.parse(bad)


def test_dns_gives_each_address_once(monkeypatch):
    answer = (0, 0, 0, "", ("10.0.0.5", 0))
    monkeypatch.setattr(policy.socket, "getaddrinfo", lambda *a, **kw: [answer, answer])
    assert policy.dns("x") == ["10.0.0.5"]
