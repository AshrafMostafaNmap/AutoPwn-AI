"""What people decide on findings, what scans decide by not seeing them, approvals and alerts (D1, F3, F4, G16, G19, G21)."""
from __future__ import annotations

import os

import pytest
from sqlalchemy import select

from autopwn.db.findings import Coverage, Origin, completed_scanners, mark_not_observed, record_observations
from autopwn.db.tables import Alert, Approval, AuditEvent, EvidenceRow, FindingEvent, FindingRow, ScanRow, ToolRun
from autopwn.domain import RunStatus
from autopwn.domain.finding_state import Event
from autopwn.services import alerts, approvals, findings
from autopwn.services.errors import Conflict, Forbidden, Invalid, NotFound
from tests.services.test_findings import found


@pytest.fixture
def issue(world):
    """One finding of ana's, with evidence."""
    (finding_id,) = found(world, "ana", ("10.0.0.5", 80, 9.8))
    sha = world.core.files.put(b"GET /\n\npassword=hunter2")
    with world.core.db.session() as s:
        s.add(EvidenceRow(finding_id=finding_id, scan_id="s1-ana", kind="proof", sha256=sha, size=22, path="x", summary={"rule": "rule-80"}))
    return finding_id, sha


def status_of(world, finding_id):
    return world.rows(select(FindingRow.status).where(FindingRow.id == finding_id))[0]


# ── reading ──

def test_the_detail_holds_everything_but_raw_answers_for_students(world, issue):
    """G19."""
    finding_id, _ = issue
    world.change_raw(finding_id, {"response": "password=hunter2"})
    mine, staff = findings.get(world.core, world.actor("ana"), finding_id), findings.get(world.core, world.actor("vic"), finding_id)
    assert mine.view.address == "10.0.0.5" and not mine.raw_allowed and "hunter2" not in str(mine.observations)
    assert staff.raw_allowed and staff.observations[0]["data"] == {"response": "password=hunter2"}
    assert [e.summary for e in mine.evidence] == [{"rule": "rule-80"}]
    for who in ("ben", "zed", "sue"):
        with pytest.raises(NotFound):
            findings.get(world.core, world.actor(who), finding_id)


def test_raw_evidence_is_for_staff_and_checked(world, issue):
    """B5, T6.6."""
    finding_id, sha = issue
    for who in ("sam", "vic", "root"):
        assert b"hunter2" in findings.raw_evidence(world.core, world.actor(who), finding_id, sha)
    with pytest.raises(Forbidden):
        findings.raw_evidence(world.core, world.actor("ana"), finding_id, sha)
    with pytest.raises(NotFound):                                       # real evidence, but not this finding's
        findings.raw_evidence(world.core, world.actor("sam"), finding_id, world.core.files.put(b"other"))
    path = world.core.files.path(sha)
    os.chmod(path, 0o644)
    path.write_bytes(b"edited")
    with pytest.raises(Conflict) as e:
        findings.raw_evidence(world.core, world.actor("sam"), finding_id, sha)
    assert e.value.code == "evidence_changed"


# ── deciding ──

def test_a_decision_needs_a_reason_and_an_accepted_risk_an_end(world, issue):
    finding_id, _ = issue
    sam, soon = world.actor("sam"), world.clock.now + 86400
    for args in (("false_positive", " "), ("risk_accepted", "known"), ("risk_accepted", "", soon)):
        with pytest.raises(Conflict):
            findings.decide(world.core, sam, finding_id, *args)
    for args in (("fixed", "x"), ("risk_accepted", "known", world.clock.now - 1)):
        with pytest.raises(Invalid):
            findings.decide(world.core, sam, finding_id, *args)
    assert findings.decide(world.core, sam, finding_id, "risk_accepted", "planned work", soon).status == "risk_accepted"
    event = world.rows(select(AuditEvent).order_by(AuditEvent.seq.desc()).limit(1))[0]
    assert (event.action, event.data["before"], event.data["after"], event.data["reason"]) == (
        "finding.accept_risk", "detected", "risk_accepted", "planned work")


def test_an_accepted_risk_ends_by_itself(world, issue):
    finding_id, _ = issue
    findings.decide(world.core, world.actor("sam"), finding_id, "risk_accepted", "planned work", world.clock.now + 60)
    assert findings.expire_accepted(world.core) == 0
    world.clock.now += 61
    assert findings.expire_accepted(world.core) == 1 and status_of(world, finding_id) == "detected"


@pytest.mark.parametrize("who,error", [("ana", Forbidden), ("vic", Forbidden), ("sue", NotFound), ("ben", NotFound)])
def test_only_the_labs_supervisors_decide(world, issue, who, error):
    finding_id, _ = issue
    actor = world.actor(who)
    for call in (lambda: findings.decide(world.core, actor, finding_id, "false_positive", "x"),
                 lambda: findings.sign_off(world.core, actor, finding_id), lambda: findings.set_remediation(world.core, actor, finding_id, "x")):
        with pytest.raises(error):
            call()


def test_from_fix_to_sign_off(world, issue):
    """F4: the supervisor retests the student's finding, the scan no longer sees it, and only then it is fixed."""
    finding_id, _ = issue
    sam = world.actor("sam")
    with world.core.db.session() as s:
        from autopwn.db.findings import move
        move(s, s.get(FindingRow, finding_id), Event.VALIDATED, actor="pipeline")
    assert findings.set_remediation(world.core, sam, finding_id, " patch it ").remediation_note == "patch it"
    with pytest.raises(Conflict) as e:
        findings.sign_off(world.core, sam, finding_id)
    assert e.value.code == "still_seen"
    scan = findings.retest(world.core, sam, finding_id)
    assert scan.requested_by == "ana" and scan.targets_requested == ["10.0.0.5"] and "discovery" in scan.techniques
    with world.core.db.session() as s:
        mark_not_observed(s, Origin("web", "ana", "pipeline", scan_id=scan.id), Coverage({"10.0.0.5"}, set(), set()))
    assert findings.sign_off(world.core, sam, finding_id, "patched").status == "fixed"
    found(world, "ana", ("10.0.0.5", 80, 9.8), scan="s3")
    assert status_of(world, finding_id) == "detected"                   # it came back


def test_a_student_retests_their_own_within_their_limits(world, issue):
    finding_id, _ = issue
    assert findings.retest(world.core, world.actor("ana"), finding_id).status == "queued"
    with pytest.raises(Exception, match="already have a scan waiting"):
        findings.retest(world.core, world.actor("ana"), finding_id)
    with pytest.raises(Forbidden):
        findings.retest(world.core, world.actor("vic"), finding_id)


# ── not observed ──

OPEN_80 = {("10.0.0.5", 80, "tcp")}


@pytest.mark.parametrize("live,open_ports,scanners,after", [
    ({"10.0.0.5"}, OPEN_80, {"nse", "nuclei"}, "not_observed"),         # looked at again by the same scanner
    ({"10.0.0.5"}, OPEN_80, {"nuclei"}, "detected"),                    # its scanner failed
    ({"10.0.0.5"}, set(), set(), "not_observed"),                       # the port is closed now
    (set(), set(), {"nse"}, "detected")])                               # the host is off: nothing is known
def test_what_not_seeing_a_finding_means(world, issue, live, open_ports, scanners, after):
    """02 section 5."""
    finding_id, _ = issue
    with world.core.db.session() as s:
        s.add(ScanRow(id="s2", lab_id="web", requested_by="ana"))
        s.flush()
        mark_not_observed(s, Origin("web", "ana", "pipeline", scan_id="s2"), Coverage(live, open_ports, scanners))
    assert status_of(world, finding_id) == after


def test_only_the_pipelines_own_findings_can_go_unseen(world):
    """The agent may have run a template the pipeline never runs."""
    from autopwn.domain import Observation
    from autopwn.pipeline.stages.normalize import normalize
    with world.core.db.session() as s:
        s.add(ToolRun(id="t1", lab_id="web", owner_id="ana", tool="nuclei", klass="touch"))
        s.add(ScanRow(id="s2", lab_id="web", requested_by="ana"))
        s.flush()
        record_observations(s, Origin("web", "ana", "agent", tool_run_id="t1"),
                            normalize([Observation("nuclei", "odd-panel", "Odd panel", "10.0.0.5", severity="high")]))
        assert mark_not_observed(s, Origin("web", "ana", "pipeline", scan_id="s2"), Coverage({"10.0.0.5"}, set(), {"nuclei"})) == []


def test_a_scanner_completed_only_if_all_its_runs_did():
    runs = {"nuclei[web]": "completed", "nuclei[network]": "partial: timed out", "nse 1/2": "completed", "nse 2/2": "completed",
            "openvas": "skipped: not configured", "cve-matcher": "completed"}
    assert completed_scanners(runs) == {"nse", "cve-matcher"}


# ── approvals ──

@pytest.fixture
def question(world, issue):
    """A scan of ana's that waits for an approval."""
    finding_id, _ = issue
    world.change(ScanRow, "s1-ana", status="awaiting_approval")
    fingerprint = world.rows(select(FindingRow.fingerprint))[0]

    def ask(scan_id="s1-ana", check="anonymous-ftp"):
        return approvals.ask_for_check(world.core, scan_id, fingerprint, check, "10.0.0.5")
    assert ask() is None
    return ask


def pending(world):
    return world.rows(select(Approval).where(Approval.status == "pending"))


@pytest.mark.parametrize("approve,answer", [(True, True), (False, False)])
def test_an_answer_starts_the_scan_again(world, question, approve, answer):
    """F3."""
    question(check="second")
    first, second = approvals.listing(world.core, world.actor("vic"), "web", status="pending").items
    assert first.finding == "issue on 80"
    approvals.decide(world.core, world.actor("sam"), first.row.id, approve, "ok")
    assert world.queue.sent == []                                       # one question is still open
    approvals.decide(world.core, world.actor("sam"), second.row.id, approve)
    assert world.queue.sent == [("autopwn.scan", "s1-ana")] and question() is answer
    with pytest.raises(Conflict):
        approvals.decide(world.core, world.actor("sam"), first.row.id, not approve)


def test_only_supervisors_of_the_lab_answer(world, question):
    (row,) = pending(world)
    for who, error in (("ana", Forbidden), ("vic", Forbidden), ("sue", NotFound), ("zed", NotFound)):
        with pytest.raises(error):
            approvals.decide(world.core, world.actor(who), row.id, True)
    with pytest.raises(Forbidden):
        approvals.listing(world.core, world.actor("ana"), "web")


def test_a_repeating_scan_does_not_repeat_the_question(world, question):
    with world.core.db.session() as s:
        s.add(ScanRow(id="s2", lab_id="web", requested_by="ana", status="running"))
    assert question("s2") is False and len(pending(world)) == 1         # the first one is still waiting
    approvals.decide(world.core, world.actor("sam"), pending(world)[0].id, False)
    assert question("s2") is False and pending(world) == []             # told no a moment ago
    world.clock.now += 8 * 86400
    assert question("s2") is None and len(pending(world)) == 1          # a week later it may ask again


def test_a_question_nobody_answers_is_a_no(world, question):
    assert approvals.expire(world.core) == 0
    world.clock.now += 7 * 86400 + 1
    assert approvals.expire(world.core) == 1 and question() is False and world.queue.sent == [("autopwn.scan", "s1-ana")]


# ── alerts ──

def kinds(world):
    return [(a.kind, a.severity) for a in world.rows(select(Alert).order_by(Alert.id))]


def test_new_serious_findings_make_one_alert(world):
    from autopwn.domain import Observation
    from autopwn.pipeline.stages.normalize import normalize
    with world.core.db.session() as s:
        s.add(ScanRow(id="s1", lab_id="web", requested_by="ana", targets_requested=["10.0.0.0/24"]))
        s.flush()
        reports = [Observation("nse", f"r{i}", "t", "10.0.0.5", i, severity="high", cvss=c) for i, c in enumerate((9.8, 9.1, 7.5, 5.0))]
        recorded = record_observations(s, Origin("web", "ana", "pipeline", scan_id="s1"), normalize(reports))
    alerts.after_scan(world.core, "s1", recorded, RunStatus.COMPLETED, "")
    (alert,) = world.rows(select(Alert))
    assert alert.message == "2 critical and 1 high new finding(s) on 10.0.0.0/24" and alert.severity == "critical"
    alerts.after_scan(world.core, "s1", [], RunStatus.COMPLETED, "")
    assert len(kinds(world)) == 1                                       # nothing new, nothing to say


def test_a_failed_scan_and_a_question_make_alerts(world, question):
    alerts.after_scan(world.core, "s1-ana", [], RunStatus.PARTIAL, "")
    assert kinds(world) == [("approval_requested", "medium"), ("scan_failed", "medium")]


def test_alerts_are_read_by_staff_and_acknowledged_by_supervisors(world, question):
    (alert,) = alerts.listing(world.core, world.actor("vic"), "web", open_only=True).items
    for who, error in (("vic", Forbidden), ("ana", Forbidden), ("sue", NotFound)):
        with pytest.raises(error):
            alerts.acknowledge(world.core, world.actor(who), alert.id)
    assert alerts.acknowledge(world.core, world.actor("sam"), alert.id).acked_by == "sam"
    assert alerts.listing(world.core, world.actor("sam"), "web", open_only=True).items == []
    with pytest.raises(Forbidden):
        alerts.listing(world.core, world.actor("ana"), "web")


def test_the_history_tells_the_whole_story(world, issue):
    finding_id, _ = issue
    findings.decide(world.core, world.actor("sam"), finding_id, "false_positive", "it is a honeypot")
    (event,) = world.rows(select(FindingEvent))
    assert (event.actor, event.from_status, event.to_status, event.reason) == ("sam", "detected", "false_positive", "it is a honeypot")
    found(world, "ana", ("10.0.0.5", 80, 9.8), scan="s2")
    assert status_of(world, finding_id) == "false_positive"             # D1


def test_denied_and_expired_tool_run_approval_sets_finished_at(world):
    from autopwn.domain.agent_plan import Klass
    from tests.services.test_agent import running

    sid = running(world, "ana", tool="validate_finding", targets=["10.0.0.5"], klass=Klass.INTRUSIVE)
    with world.core.db.session() as s:
        ap_deny = Approval(lab_id="web", scan_id=None, technique="validate_finding", target="10.0.0.5",
                           requested_by="ana", status="pending", created_at=world.clock.now)
        ap_exp = Approval(lab_id="web", scan_id=None, technique="validate_finding", target="10.0.0.5",
                          requested_by="ana", status="pending", created_at=world.clock.now)
        s.add_all([ap_deny, ap_exp])
        s.flush()
        tr_deny = ToolRun(id="tr-deny", lab_id="web", owner_id="ana", session_id=sid, tool="validate_finding",
                          args={}, klass="intrusive", queue="tools", status="awaiting_approval",
                          approval_id=ap_deny.id, created_at=world.clock.now)
        tr_exp = ToolRun(id="tr-exp", lab_id="web", owner_id="ana", session_id=sid, tool="validate_finding",
                         args={}, klass="intrusive", queue="tools", status="awaiting_approval",
                         approval_id=ap_exp.id, created_at=world.clock.now)
        s.add_all([tr_deny, tr_exp])
        s.flush()
        ap_deny.tool_run_id = tr_deny.id
        ap_exp.tool_run_id = tr_exp.id
        ap_deny_id = ap_deny.id

    approvals.decide(world.core, world.actor("sam"), ap_deny_id, False, "no")
    with world.core.db.session() as s:
        tr = s.get(ToolRun, "tr-deny")
        assert tr.status == "denied" and tr.finished_at == world.clock.now

    world.clock.now += 7 * 86400 + 1
    approvals.expire(world.core)
    with world.core.db.session() as s:
        tr = s.get(ToolRun, "tr-exp")
        assert tr.status == "cancelled" and tr.finished_at == world.clock.now


def test_scans_and_findings_enforce_effective_permission_overrides(world, issue):
    from autopwn.services import permissions, scans

    finding_id, sha = issue
    world.change_raw(finding_id, {"response": "password=hunter2"})
    root, sam = world.actor("root"), world.actor("sam")

    permissions.set_user_permission(world.core, root, "sam", "results.read", effect="deny")
    with pytest.raises(Forbidden):
        scans.get(world.core, sam, "s1-ana")
    with pytest.raises(Forbidden):
        findings.get(world.core, sam, finding_id)
    permissions.clear_user_permission(world.core, root, "sam", "results.read")

    permissions.set_user_permission(world.core, root, "sam", "scans.cancel", effect="deny")
    with pytest.raises(Forbidden):
        scans.cancel(world.core, sam, "s1-ana")
    permissions.clear_user_permission(world.core, root, "sam", "scans.cancel")

    permissions.set_user_permission(world.core, root, "sam", "evidence.raw", effect="deny")
    detail = findings.get(world.core, sam, finding_id)
    assert detail.raw_allowed is False and "hunter2" not in str(detail.observations)
    with pytest.raises(Forbidden):
        findings.raw_evidence(world.core, sam, finding_id, sha)
    permissions.clear_user_permission(world.core, root, "sam", "evidence.raw")

    permissions.set_user_permission(world.core, root, "sam", "findings.set_status", effect="deny")
    with pytest.raises(Forbidden):
        findings.decide(world.core, sam, finding_id, "false_positive", "x")
