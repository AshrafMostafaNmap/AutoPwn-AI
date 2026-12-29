"""The one writer of findings and the pipeline's storage (D1 to D5, B5, B6)."""
from __future__ import annotations

import threading

import pytest
from sqlalchemy import func, select

from autopwn.db import audit
from autopwn.db.files import FileStore
from autopwn.db.findings import Origin, move, record_observations, rescore
from autopwn.db.sink import DbSink, load_scan
from autopwn.db.tables import (
    AssetRow,
    AuditEvent,
    EvidenceRow,
    FindingEvent,
    FindingRow,
    Lab,
    ObservationRow,
    ScanRow,
    ServiceRow,
    StageOutput,
    User,
)
from autopwn.domain import (
    TECHNIQUES,
    Asset,
    Criticality,
    Evidence,
    Finding,
    Observation,
    RunStatus,
    Service,
    StageRun,
    Verdict,
)
from autopwn.domain.finding_state import Event
from autopwn.domain.scope import Scope
from autopwn.pipeline import Stage, StageContext, build_stages, run_scan
from autopwn.pipeline import StageOutput as Output
from autopwn.pipeline.stages.normalize import normalize


@pytest.fixture
def lab(db):
    with db.session() as s:
        s.add_all([User(id=u, username=u, role="student", password_hash="h") for u in ("ana", "ben")])
        s.flush()
        s.add(Lab(id="lab", name="lab", owner_id="ana", scope={"in_scope": ["10.0.0.0/24"]}, hosts={"web.lab": "10.0.0.5"}))
        s.flush()
        s.add_all([ScanRow(id=i, lab_id="lab", requested_by="ana", techniques=list(TECHNIQUES),
                           targets_resolved={"web.lab": ["10.0.0.5"], "10.0.0.0/30": ["10.0.0.0/30"]}) for i in ("s1", "s2")])
    return db


def scan_origin(scan="s1", owner="ana"):
    return Origin("lab", owner, "pipeline", scan_id=scan)


def ftp(scanner="nse", rule="nse:ftp-anon:x", title="Anonymous FTP login allowed", **kw):
    return Observation(scanner, rule, title, "10.0.0.5", 21, **{"severity": "medium", "cvss": 5.3, **kw})


def record(db, origin, *observations):
    with db.session() as s:
        return record_observations(s, origin, normalize(list(observations)))


def one(db, table):
    with db.session() as s:
        return s.scalars(select(table)).one()


def count(db, table):
    with db.session() as s:
        return s.scalar(select(func.count()).select_from(table))


# ── the writer ──

def test_a_second_scan_adds_to_the_first_and_empties_nothing(lab):
    """D3."""
    record(lab, scan_origin("s1"), ftp(cve=["CVE-1999-0497"], cwe="CWE-284", cvss=6.4))
    (again,) = record(lab, scan_origin("s2"), ftp())
    row = one(lab, FindingRow)
    assert not again.new and count(lab, ObservationRow) == 2
    assert (row.cve, row.cwe, row.cvss, row.first_seen_scan, row.last_seen_scan) == (["CVE-1999-0497"], "CWE-284", 6.4, "s1", "s2")


def test_the_pipeline_and_the_agent_meet_in_one_finding(lab):
    """D2, D4: another tool, another path, the same issue."""
    record(lab, scan_origin(), ftp())
    with lab.session() as s:
        from autopwn.db.tables import ToolRun
        s.add(ToolRun(id="t1", lab_id="lab", owner_id="ana", tool="nuclei", klass="touch"))
    record(lab, Origin("lab", "ana", "agent", tool_run_id="t1"), ftp("nuclei", "ftp-anonymous-login"))
    assert one(lab, FindingRow).source == "pipeline" and count(lab, ObservationRow) == 2


def test_each_owner_keeps_their_own_findings(lab):
    record(lab, scan_origin("s1", "ana"), ftp())
    record(lab, scan_origin("s2", "ben"), ftp())
    assert count(lab, FindingRow) == 2 and count(lab, AssetRow) == 1


def test_recording_the_same_scan_twice_changes_nothing(lab):
    """R2: the stage ran again after a crash."""
    for _ in range(2):
        record(lab, scan_origin("s1"), ftp(), ftp("openvas", "1.3.6.1.4.1.25623.1.0.900600"))
    assert count(lab, FindingRow) == 1 and count(lab, ObservationRow) == 2


def test_a_run_must_say_what_it_is(lab):
    with pytest.raises(ValueError):
        record(lab, Origin("lab", "ana", "agent"), ftp())


@pytest.mark.parametrize("event,kw,kept", [
    (Event.VALIDATED, {}, "validated"), (Event.MARK_FALSE_POSITIVE, {"reason": "honeypot"}, "false_positive"),
    (Event.ACCEPT_RISK, {"reason": "planned", "until": 9e9}, "risk_accepted")])
def test_seeing_it_again_never_undoes_a_decision(lab, event, kw, kept):
    """D1."""
    record(lab, scan_origin("s1"), ftp())
    with lab.session() as s:
        move(s, s.scalars(select(FindingRow)).one(), event, actor="sam", **kw)
    record(lab, scan_origin("s2"), ftp())
    assert one(lab, FindingRow).status == kept


def test_a_fixed_finding_that_comes_back_is_a_regression(lab):
    record(lab, scan_origin("s1"), ftp())
    with lab.session() as s:
        row = s.scalars(select(FindingRow)).one()
        move(s, row, Event.VALIDATED, actor="pipeline")
        move(s, row, Event.SIGN_OFF, actor="sam")
    (seen,) = record(lab, scan_origin("s2"), ftp())
    assert seen.transition.regression and one(lab, FindingRow).status == "detected"
    with lab.session() as s:
        history = [(e.from_status, e.to_status, e.actor) for e in s.scalars(select(FindingEvent).order_by(FindingEvent.id))]
    assert history == [("detected", "validated", "pipeline"), ("validated", "fixed", "sam"), ("fixed", "detected", "pipeline")]


def test_text_a_database_cannot_hold_is_cleaned(lab):
    record(lab, scan_origin(), ftp(title="bad\x00title", data={"output": "x\x00y\ud800"}))
    assert one(lab, FindingRow).title == "bad�title" and one(lab, ObservationRow).raw["data"]["output"] == "x�y?"


def test_the_score_follows_the_lab_and_the_asset(lab):
    record(lab, scan_origin(), ftp(cvss=10.0))
    assert one(lab, FindingRow).risk_score == 10.0
    with lab.session() as s:
        s.get(Lab, "lab").exposure = "isolated"
        asset = s.scalars(select(AssetRow)).one()
        asset.criticality = Criticality.LOW.value
        rescore(s, s.get(Lab, "lab"), asset)
    row = one(lab, FindingRow)
    assert row.risk_score == 1.6 and row.band == "critical"


@pytest.mark.pg
def test_two_scans_at_once_make_one_finding(pg, request):
    with pg.session() as s:
        s.add(User(id="ana", username="ana", role="student", password_hash="h"))
        s.flush()
        s.add(Lab(id="lab", name="lab", owner_id="ana"))
        s.flush()
        s.add_all([ScanRow(id=f"s{i}", lab_id="lab", requested_by="ana") for i in range(8)])
    errors = []

    def work(i):
        try:
            record(pg, scan_origin(f"s{i}"), ftp())
        except Exception as e:
            errors.append(e)
    threads = [threading.Thread(target=work, args=(i,)) for i in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert errors == [] and count(pg, FindingRow) == 1 and count(pg, ObservationRow) == 8


# ── the sink ──

class Fake(Stage):
    def __init__(self, name, technique, items):
        self.name, self.technique, self.items = name, technique, items

    def execute(self, inputs, ctx):
        if isinstance(self.items, Exception):
            raise self.items
        return Output(self.items)


@pytest.fixture
def world(lab, tmp_path):
    files = FileStore(tmp_path / "evidence")
    stages = build_stages()
    output = b"<nmaprun/>"
    seen = ftp(evidence=[files.put(output)], data={"output": "230 Login"})

    class Vulnscan(Fake):
        def execute(self, inputs, ctx):
            ctx.collected.append(Evidence(seen.evidence[0], len(output), "scanner_output", "nse", "10.0.0.5", command="nmap -- 10.0.0.5"))
            return super().execute(inputs, ctx)
    stages["discovery"] = Fake("discovery", "discovery", [Asset("10.0.0.5"), Asset("10.0.0.2", ["by-dns"])])
    stages["enumeration"] = Fake("enumeration", "port_scan", [Service("10.0.0.5", 21, name="ftp", product="vsftpd")])
    stages["vulnscan"] = Vulnscan("vulnscan", "vuln_scan", [seen])

    def run(scan_id="s1", **kw):
        with lab.session() as s:
            scan = load_scan(s, scan_id)
        ctx = StageContext(scan, Scope(["10.0.0.0/24"]), files, DbSink(lab, scan_origin(scan_id)), sleep=lambda s: None, **kw)
        return run_scan(ctx, stages)
    return lab, stages, run


def test_a_scan_is_stored_stage_by_stage(world):
    db, _, run = world
    scan = run()
    assert scan.status is RunStatus.AWAITING_APPROVAL               # the FTP login needs one
    with db.session() as s:
        stored = load_scan(s, "s1")
        assert [(a.address, a.hostname) for a in s.scalars(select(AssetRow).order_by(AssetRow.address))] == [
            ("10.0.0.2", "by-dns"), ("10.0.0.5", "web.lab")]
        row, service = s.scalars(select(FindingRow)).one(), s.scalars(select(ServiceRow)).one()
        assert row.service_id == service.id and service.product == "vsftpd"
    assert stored.targets == ["10.0.0.5", "10.0.0.0/30"] and stored.stage("validate").status is RunStatus.AWAITING_APPROVAL


def test_every_finding_has_its_evidence_and_the_audit_chain_covers_it(world):
    """B5, T4.6."""
    db, _, run = world
    assert run(approve=lambda f, check: False).status is RunStatus.COMPLETED
    with db.session() as s:
        row = s.scalars(select(FindingRow)).one()
        linked = {e.kind: e for e in s.scalars(select(EvidenceRow).where(EvidenceRow.finding_id == row.id))}
        audited = {sha for e in s.scalars(select(AuditEvent).where(AuditEvent.action == "evidence.stored")) for sha in e.data["sha256"]}
        assert audit.first_broken(s) is None
    assert set(linked) == {"scanner_output", "proof"} and {e.sha256 for e in linked.values()} <= audited
    assert linked["scanner_output"].summary["command"] == "nmap -- 10.0.0.5"
    assert "230 Login" not in str(linked["proof"].summary)


def test_a_verdict_moves_the_state_and_the_rest_is_kept_in_the_history(world, monkeypatch):
    from autopwn.pipeline import validators
    db, _, run = world
    answer = {"verdict": Verdict.NOT_CONFIRMED}
    monkeypatch.setattr(validators, "VALIDATORS", (validators.Validator(
        "look", "looks", lambda f: True, lambda f, c: validators.CheckResult(answer["verdict"], "said so")),))
    run("s1")
    row = one(db, FindingRow)
    event = one(db, FindingEvent)
    assert row.status == "detected" and event.reason == "not confirmed: look: said so"
    answer["verdict"] = Verdict.CONFIRMED
    run("s2")
    assert one(db, FindingRow).status == "validated"


def test_a_scan_continues_in_another_worker(world):
    """B6, D5: only what is in the database is left."""
    db, stages, run = world
    good, stages["vulnscan"] = stages["vulnscan"], Fake("vulnscan", "vuln_scan", RuntimeError("killed"))
    assert run().status is RunStatus.FAILED and count(db, ServiceRow) == 1
    stages["vulnscan"] = good
    stages["discovery"].items = RuntimeError("must not run again")
    assert run(approve=lambda f, check: False).status is RunStatus.COMPLETED
    with db.session() as s:
        (stored,) = s.get(StageOutput, ("s1", "evidence")).items
    assert stored["observations"][0]["data"]["output"] == "230 Login"


def test_a_stage_is_stored_whole_or_not_at_all(lab):
    sink = DbSink(lab, scan_origin())
    with lab.session() as s:
        scan = load_scan(s, "s1")
    broken = Finding("v1:x", "t", "10.0.0.5", observations=[ftp()])
    broken.title = None                                              # the row cannot be written
    with pytest.raises(Exception):  # noqa: B017  (each database names it differently)
        sink.finished(scan, StageRun("normalize", RunStatus.COMPLETED), [broken], [])
    assert count(lab, StageOutput) == 0 and count(lab, FindingRow) == 0 and count(lab, AssetRow) == 0
