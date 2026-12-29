"""Who sees which findings."""
from __future__ import annotations

import pytest

from autopwn.db.findings import Origin, record_observations, upsert_service
from autopwn.db.tables import ScanRow
from autopwn.domain import Observation, Service
from autopwn.pipeline.stages.normalize import normalize
from autopwn.services import findings
from autopwn.services.errors import NotFound


def found(world, owner, *places, scan="s1", source="pipeline", lab="web"):
    """Record one finding per (address, port, cvss), as a scan of this user would. Returns their ids."""
    reports = [Observation("nse", f"rule-{port}", f"issue on {port}", address, port, severity="high", cvss=cvss)
               for address, port, cvss in places]
    scan_id = f"{scan}-{owner}"
    with world.core.db.session() as s:
        if s.get(ScanRow, scan_id) is None:
            s.add(ScanRow(id=scan_id, lab_id=lab, requested_by=owner, status="completed"))
            s.flush()
        origin = Origin(lab, owner, source, scan_id=scan_id)
        for address, port, _ in places:
            upsert_service(s, origin, Service(address, port))
        return [r.row.id for r in record_observations(s, origin, normalize(reports))]


def test_a_student_sees_their_own_and_staff_see_everyones(world):
    found(world, "ana", ("10.0.0.5", 80, 7.5), ("10.0.0.5", 21, 9.8))
    found(world, "ben", ("10.0.0.6", 80, 5.0))

    def seen(who, **kw):
        return [(f.address, f.port) for f in findings.listing(world.core, world.actor(who), "web", **kw).items]
    assert seen("ana") == [("10.0.0.5", 21), ("10.0.0.5", 80)] and seen("ana", owner_id="ben") == seen("ana")
    assert seen("sam") == seen("vic") == seen("root") == [("10.0.0.5", 21), ("10.0.0.5", 80), ("10.0.0.6", 80)]
    assert seen("sam", owner_id="ben") == [("10.0.0.6", 80)] and seen("sam", band="critical") == [("10.0.0.5", 21)]
    for outsider in ("sue", "zed"):
        with pytest.raises(NotFound):
            seen(outsider)


def test_record_agent_finding_rejects_locked_or_unauthorized_lab(world):
    from autopwn.db.tables import Lab
    from autopwn.services.errors import Forbidden

    world.change(Lab, "web", locked=True)
    with pytest.raises(Forbidden):
        findings.record_agent_finding(
            world.core, world.actor("ana"), "web", "sess-1",
            title="Test", target="10.0.0.5", severity="high",
        )
    world.change(Lab, "web", locked=False, authorization=None)
    with pytest.raises(Forbidden):
        findings.record_agent_finding(
            world.core, world.actor("ana"), "web", "sess-1",
            title="Test", target="10.0.0.5", severity="high",
        )


def test_record_agent_finding_rejects_target_outside_active_task(world):
    from autopwn.domain.agent_plan import Klass
    from autopwn.toolkit import dispatch
    from tests.services.test_agent import running

    sid = running(world, "ana", klass=Klass.READ, tool="record_agent_finding", targets=["10.0.0.5"])
    res = dispatch(world.core, world.actor("ana"), sid, "record_agent_finding", {
        "title": "Wrong task target", "target": "10.0.0.6", "severity": "high",
    })
    assert not res.ok and res.data.get("code") == "not_in_task"


def test_record_agent_finding_uses_v1_fingerprint_and_session_vault(world):
    from autopwn.db.tables import FindingRow, ToolRun
    from autopwn.domain.agent_plan import Klass
    from autopwn.services.vault_store import VaultStore
    from tests.services.test_agent import running

    sid = running(world, "ana", klass=Klass.INTRUSIVE, tool="validate_finding", targets=["10.0.0.5"])
    vs = VaultStore(world.core.settings.data_dir, world.core.settings.signing_secret())
    v = vs.load(sid)
    v.tokenize("MY_CUSTOM_OPAQUE_SECRET_XYZ", kind="cookie", hint="sid")
    vs.save(sid, v)

    saved = findings.record_agent_finding(
        world.core, world.actor("ana"), "web", sid,
        title="Custom Finding", target="10.0.0.5", port=80, severity="medium",
        evidence="leaked value MY_CUSTOM_OPAQUE_SECRET_XYZ in body",
    )
    assert saved["fingerprint"].startswith("v1:")
    with world.core.db.session() as s:
        row = s.get(FindingRow, saved["finding_id"])
        assert row is not None
        tr = s.query(ToolRun).filter_by(tool="record_agent_finding", session_id=sid).one()
        assert tr.klass == "session" and tr.queue == "inline"
        from autopwn.db.tables import ObservationRow
        obs = s.query(ObservationRow).filter_by(finding_id=row.id).one()
        ev_ref = obs.raw["evidence"][0]
        raw_ev = world.core.files.read(ev_ref).decode("utf-8")
        assert "MY_CUSTOM_OPAQUE_SECRET_XYZ" not in raw_ev


def test_retest_null_asset_raises_invalid(world):
    from autopwn.db.tables import FindingRow
    from autopwn.services.errors import Invalid

    (fid,) = found(world, "ana", ("10.0.0.5", 80, 7.5))
    world.change(FindingRow, fid, asset_id=None)
    with pytest.raises(Invalid):
        findings.retest(world.core, world.actor("ana"), fid)


def test_expire_accepted_writes_audit_event(world):
    from sqlalchemy import select

    from autopwn.db.tables import AuditEvent, FindingRow

    (fid,) = found(world, "ana", ("10.0.0.5", 80, 7.5))
    world.change(FindingRow, fid, status="risk_accepted", accepted_until=world.core.clock() - 10)
    assert findings.expire_accepted(world.core) == 1
    with world.core.db.session() as s:
        ev = s.scalars(select(AuditEvent).where(AuditEvent.action == "finding.acceptance_expired")).all()
        assert len(ev) == 1


def test_completed_scanners_allows_single_completed_nuclei_leg():
    from autopwn.db.findings import completed_scanners

    assert "nuclei" in completed_scanners({"nuclei[web]": "completed", "httpx": "completed"})
    assert "nuclei" in completed_scanners({"nuclei[network]": "completed"})
    assert "nuclei" not in completed_scanners({"nuclei[web]": "completed", "nuclei[network]": "partial: timeout"})
    assert "nuclei" not in completed_scanners({"nuclei[web]": "completed", "httpx": "partial: timeout"})


def test_mark_not_observed_only_treats_tcp_ports_as_closed(world):
    from autopwn.db.findings import Coverage, mark_not_observed
    from autopwn.db.tables import FindingRow, ObservationRow, ScanRow
    from autopwn.domain import Observation, Service
    from autopwn.pipeline.stages.normalize import normalize

    with world.core.db.session() as s:
        s.add(ScanRow(id="s-udp-1", lab_id="web", requested_by="ana", status="completed"))
        s.add(ScanRow(id="s-udp-2", lab_id="web", requested_by="ana", status="completed"))
        s.flush()
        o1 = Origin("web", "ana", "pipeline", scan_id="s-udp-1")
        upsert_service(s, o1, Service("10.0.0.5", 161, protocol="udp"))
        upsert_service(s, o1, Service("10.0.0.5", 80, protocol="tcp"))
        recs = record_observations(s, o1, normalize([
            Observation("nse", "snmp-info", "SNMP info", "10.0.0.5", 161, protocol="udp", severity="medium"),
            Observation("nse", "http-title", "HTTP issue", "10.0.0.5", 80, protocol="tcp", severity="medium"),
        ]))
        udp_id, tcp_id = recs[0].row.id, recs[1].row.id
        # Neither port appears in seen.open and scanner did not complete:
        # only TCP should be marked fixed/not_observed because absence in TCP scan does not prove UDP closed.
        o2 = Origin("web", "ana", "pipeline", scan_id="s-udp-2")
        gone = mark_not_observed(s, o2, Coverage(live={"10.0.0.5"}, open=set(), scanners=set()))
        assert {r.id for r in gone} == {tcp_id}
        assert s.get(FindingRow, udp_id).status == "detected"
        assert s.query(ObservationRow).filter_by(finding_id=udp_id).count() == 1


def test_record_agent_finding_accepts_cidr_task_and_persists_retrievable_evidence(world):
    from autopwn.services import agent_plans, agent_sessions, labs
    from tests.services.test_agent import a_plan

    ana = world.actor("ana")
    root = world.actor("root")
    labs.set_slice(world.core, root, "web", "ana", ["10.0.0.4/30"])
    sid = agent_sessions.create(world.core, ana, "web").id
    plan = agent_plans.propose(world.core, ana, sid, a_plan(tool="http_request", targets=["10.0.0.4/30"]))
    agent_plans.approve(world.core, ana, sid, plan.rev)

    saved = findings.record_agent_finding(
        world.core, ana, "web", sid,
        title="Exposed Admin Config", target="10.0.0.5", severity="high",
        evidence="HTTP/1.1 200 OK\nX-Config: debug=true",
        resolver=lambda _: [],
    )
    detail = findings.get(world.core, root, saved["finding_id"])
    assert len(detail.evidence) == 1
    raw = findings.raw_evidence(world.core, root, saved["finding_id"], detail.evidence[0].sha256)
    assert b"debug=true" in raw
