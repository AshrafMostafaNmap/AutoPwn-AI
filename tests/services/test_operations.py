"""Assets, schedules, reports and the overview (F5, F6, G14, G20, G24, G25, G33, G36, S10, S13)."""
from __future__ import annotations

import os
from datetime import UTC, datetime

import pytest
from sqlalchemy import insert, select

from autopwn.db.tables import Alert, AssetRow, FindingRow, Lab, LabAccess, ObservationRow, ScanRow, ScanSchedule
from autopwn.services import assets, findings, overview, reports, schedules
from autopwn.services.errors import Conflict, Forbidden, Invalid, NotFound
from tests.services.test_findings import found

# ── assets ──


def test_a_student_sees_the_hosts_in_their_slice(world):
    found(world, "ana", ("10.0.0.5", 80, 9.0), ("10.0.0.5", 22, 5.0), ("10.0.0.6", 80, 5.0))
    found(world, "ben", ("10.0.0.5", 80, 9.0), ("10.0.0.9", 80, 5.0))

    def seen(who):
        return [(a.row.address, [x.port for x in a.services], a.findings) for a in assets.listing(world.core, world.actor(who), "web").items]
    assert seen("ana") == [("10.0.0.5", [22, 80], 2), ("10.0.0.6", [80], 1)]
    assert seen("sam") == [("10.0.0.5", [22, 80], 3), ("10.0.0.6", [80], 1), ("10.0.0.9", [80], 1)]


def test_criticality_ranks_the_assets_findings_again(world):
    found(world, "ana", ("10.0.0.5", 80, 10.0), ("10.0.0.6", 80, 10.0))
    (asset,) = world.rows(select(AssetRow).where(AssetRow.address == "10.0.0.5"))
    assets.set_criticality(world.core, world.actor("sam"), asset.id, "low")
    assert sorted(world.rows(select(FindingRow.risk_score))) == [4.0, 10.0]
    assets.set_criticality(world.core, world.actor("sam"), asset.id, None)
    assert world.rows(select(FindingRow.risk_score)) == [10.0, 10.0]
    with pytest.raises(Invalid):
        assets.set_criticality(world.core, world.actor("sam"), asset.id, "huge")
    for who, error in (("ana", Forbidden), ("vic", Forbidden), ("sue", NotFound)):
        with pytest.raises(error):
            assets.set_criticality(world.core, world.actor(who), asset.id, "low")


# ── schedules ──

def at(text):
    return datetime.fromisoformat(text).replace(tzinfo=UTC).timestamp()


@pytest.mark.parametrize("now,rule,due", [
    ("2026-12-12T12:00", {"kind": "hours", "every_hours": 6}, "2026-12-12T18:00"),
    ("2026-12-12T12:00", {"kind": "daily", "time_of_day": "13:30"}, "2026-12-12T13:30"),
    ("2026-12-12T12:00", {"kind": "daily", "time_of_day": "12:00"}, "2026-12-13T12:00"),
    ("2026-12-12T12:00", {"kind": "weekly", "time_of_day": "08:00", "weekday": 0}, "2026-12-14T08:00"),
    ("2026-12-12T12:00", {"kind": "weekly", "time_of_day": "08:00", "weekday": 5}, "2026-12-19T08:00"),
    ("2026-12-12T12:00", {"kind": "weekly", "time_of_day": "18:00", "weekday": 5}, "2026-12-12T18:00")])
def test_when_a_schedule_runs_next(now, rule, due):
    assert schedules.next_run(rule.pop("kind"), at(now), **rule) == at(due)


EVERY_HOUR = {"targets": ["web.lab"], "kind": "hours", "every_hours": 1}


@pytest.mark.parametrize("change", [{"every_hours": 0}, {"every_hours": 1.5}, {"kind": "cron"}, {"kind": "daily"}, {"targets": []},
                                    {"kind": "weekly", "time_of_day": "08:00", "weekday": 7}, {"rate_profile": "warp"},
                                    {"techniques": ["explode"]}, {"owner_id": "ben"}])
def test_bad_schedules_are_refused(world, change):
    with pytest.raises(Invalid):
        schedules.create(world.core, world.actor("sam"), "web", {**EVERY_HOUR, **change})


def test_schedules_belong_to_supervisors(world):
    row = schedules.create(world.core, world.actor("sam"), "web", EVERY_HOUR)
    for who, error in (("ana", Forbidden), ("vic", Forbidden), ("sue", NotFound)):
        with pytest.raises(error):
            schedules.update(world.core, world.actor(who), row.id, {"enabled": False})
        with pytest.raises(error):
            schedules.create(world.core, world.actor(who), "web", EVERY_HOUR)
    assert len(schedules.listing(world.core, world.actor("vic"), "web")) == 1
    schedules.delete(world.core, world.actor("sam"), row.id)
    assert schedules.listing(world.core, world.actor("sam"), "web") == []


def test_a_due_schedule_starts_one_scan_and_keeps_one_waiting(world):
    """F5, G24."""
    row = schedules.create(world.core, world.actor("sam"), "web", EVERY_HOUR)
    assert schedules.run_due(world.core) == 0
    world.clock.now += 3600
    assert schedules.run_due(world.core) == 1 and schedules.run_due(world.core) == 0
    (first,) = world.rows(select(ScanRow))
    assert (first.schedule_id, first.requested_by, first.status) == (row.id, "sam", "queued")
    world.change(ScanRow, first.id, status="running")
    world.clock.now += 3600
    assert schedules.run_due(world.core) == 1                           # waits behind the running one
    world.clock.now += 3600
    assert schedules.run_due(world.core) == 0                           # and no second one waits
    assert [a.kind for a in world.rows(select(Alert))] == ["schedule_skipped"] and len(world.rows(select(ScanRow))) == 2
    schedules.update(world.core, world.actor("sam"), row.id, {"enabled": False})
    world.clock.now += 86400
    assert schedules.run_due(world.core) == 0


@pytest.mark.parametrize("table,key,change", [(Lab, "web", {"authorization": None}), (LabAccess, ("web", "sam"), {"access": "viewer"}),
                                              (Lab, "web", {"scope": {"in_scope": ["10.9.0.0/24"]}})])
def test_a_schedule_is_checked_again_at_every_run(world, table, key, change):
    schedules.create(world.core, world.actor("sam"), "web", EVERY_HOUR)
    world.change(table, key, **change)
    world.clock.now += 3600
    assert schedules.run_due(world.core) == 0 and world.rows(select(ScanRow)) == []
    (alert,) = world.rows(select(Alert))
    assert alert.kind == "schedule_skipped" and "refused" in alert.message
    assert world.rows(select(ScanSchedule.next_run))[0] > world.clock.now       # it does not try again every minute


# ── reports ──

def test_the_executive_report_has_no_technical_output(world):
    """S10, S13."""
    (finding_id, _) = found(world, "ana", ("10.0.0.5", 80, 9.8), ("10.0.0.5", 21, 5.0))
    world.change_raw(finding_id, {"request": "GET /secret-path", "response": "HTTP/1.1 200 OK"})
    row = reports.create(world.core, world.actor("sam"), "web", "executive")
    _, body = reports.read(world.core, world.actor("vic"), row.id)
    assert "Executive summary: Web lab" in body and "issue on 80" in body and "Authorized by:** Dean (LAB-1)" in body
    assert "secret-path" not in body and "HTTP/1.1" not in body and "issue on 21" not in body       # only the serious ones
    assert "not an official CVSS formula" in body


def test_the_technical_report_tells_how_to_fix_each_finding(world):
    (finding_id,) = found(world, "ana", ("10.0.0.5", 80, 9.8))
    findings.set_remediation(world.core, world.actor("sam"), finding_id, "upgrade it")
    findings.decide(world.core, world.actor("sam"), finding_id, "false_positive", "a honeypot")
    _, body = reports.read(world.core, world.actor("sam"), reports.create(world.core, world.actor("sam"), "web", "technical").id)
    for part in ("`10.0.0.5:80`", "CVSS 9.8", "nse:rule-80", "**Fix:** upgrade it", "detected to false positive", "a honeypot", "1 false positive"):
        assert part in body, part


def test_report_totals_and_priorities_cover_findings_beyond_the_detail_limit(world):
    found(world, "ana", ("10.0.0.5", 80, 7.5))
    with world.core.db.session() as s:
        s.execute(insert(FindingRow), [
            {"lab_id": "web", "owner_id": "ana", "source": "pipeline", "fingerprint": f"closed-{i}",
             "title": f"Closed finding {i}", "band": "critical", "cvss": 9.8, "risk_score": 9.8, "status": "fixed"}
            for i in range(1000)
        ])
    sam = world.actor("sam")
    _, body = reports.read(world.core, sam, reports.create(world.core, sam, "web", "executive").id)
    assert "| High | 1 | 0 |" in body
    assert "1000 fixed" in body
    assert "Showing the highest-risk open finding." in body
    assert "issue on 80" in body
    _, technical = reports.read(world.core, sam, reports.create(world.core, sam, "web", "technical").id)
    assert "| High | 1 | 0 |" in technical and "1,000 of 1,001 findings" in technical


def test_technical_sources_include_an_older_source_outside_the_observation_limit(world):
    [finding_id] = found(world, "ana", ("10.0.0.5", 80, 7.5))
    with world.core.db.session() as s:
        older = s.scalar(select(ObservationRow).where(ObservationRow.finding_id == finding_id))
        for serial in range(21):
            s.add(ObservationRow(finding_id=finding_id, scan_id=older.scan_id, scanner="later", rule_id="same",
                                 raw_hash=older.raw_hash, raw={"description": "Recent description"},
                                 seen_at=older.seen_at + serial + 1))
        s.flush()
        sources, recent = reports._technical_observations(s, [finding_id])
        assert sources[finding_id] == ["later:same", "nse:rule-80"]
        assert len(recent[finding_id]) == 20
    sam = world.actor("sam")
    _, body = reports.read(world.core, sam, reports.create(world.core, sam, "web", "technical").id)
    assert "later:same, nse:rule-80" in body


def test_what_a_target_says_cannot_become_markup():
    assert reports.text("<script>|x|\n# big `code` [l](http://e)") == r"\<script\>\|x\| \# big \`code\` \[l\](http://e)"


def test_a_student_reports_on_their_own_findings(world):
    """G25."""
    found(world, "ana", ("10.0.0.5", 80, 9.8))
    found(world, "ben", ("10.0.0.6", 80, 9.8))
    mine = reports.create(world.core, world.actor("ana"), "web", "technical")
    _, body = reports.read(world.core, world.actor("ana"), mine.id)
    assert "10.0.0.5" in body and "10.0.0.6" not in body.split("## Findings by severity")[1] and "the findings of ana only" in body
    theirs = reports.create(world.core, world.actor("sam"), "web", "technical")
    assert [r.id for r in reports.listing(world.core, world.actor("ana"), "web").items] == [mine.id]
    assert len(reports.listing(world.core, world.actor("vic"), "web").items) == 2
    for who, row in (("ana", theirs), ("ben", mine), ("sue", mine)):
        with pytest.raises(NotFound):
            reports.read(world.core, world.actor(who), row.id)
    world.change(LabAccess, ("web", "ana"), permissions={"report_export": False})
    for who in ("ana", "vic"):
        with pytest.raises(Forbidden):
            reports.create(world.core, world.actor(who), "web", "technical")


def test_a_changed_report_is_not_shown(world):
    row = reports.create(world.core, world.actor("sam"), "web", "technical")
    path = world.core.files.path(row.sha256)
    os.chmod(path, 0o644)
    path.write_text("all is well")
    with pytest.raises(Conflict):
        reports.read(world.core, world.actor("sam"), row.id)


# ── overview ──

def test_the_overview_counts_what_is_open_and_what_waits(world):
    (worst, _) = found(world, "ana", ("10.0.0.5", 80, 9.8), ("10.0.0.5", 21, 5.0), scan="s1")
    found(world, "ana", ("10.0.0.5", 21, 5.0), scan="s2")
    world.change(ScanRow, "s1-ana", finished_at=1.0)
    world.change(ScanRow, "s2-ana", finished_at=2.0)
    before = overview.get(world.core, world.actor("vic"), "web")
    assert before.open["critical"] == 1 and before.open["medium"] == 1 and before.risk == 14.8
    assert [(p.scan_id, p.bands["critical"], p.bands["medium"]) for p in before.trend] == [("s1-ana", 1, 1), ("s2-ana", 0, 1)]
    findings.decide(world.core, world.actor("sam"), worst, "risk_accepted", "planned", world.clock.now + 86400)
    after = overview.get(world.core, world.actor("sam"), "web")
    assert after.open["critical"] == 0 and after.risk == 5.0 and after.expiring == 1
    world.clock.now += 86400
    assert overview.get(world.core, world.actor("sam"), "web").expiring == 0
    with pytest.raises(Forbidden):
        overview.get(world.core, world.actor("ana"), "web")


def test_trend_uses_the_severity_observed_in_each_scan(world):
    found(world, "ana", ("10.0.0.5", 80, 5.3), scan="old")
    found(world, "ana", ("10.0.0.5", 80, 9.8), scan="new")
    world.change(ScanRow, "old-ana", finished_at=1.0)
    world.change(ScanRow, "new-ana", finished_at=2.0)
    old, new = overview.get(world.core, world.actor("sam"), "web").trend
    assert (old.bands["medium"], old.bands["critical"]) == (1, 0)
    assert (new.bands["medium"], new.bands["critical"]) == (0, 1)


def test_denying_and_expiring_intrusive_tool_run_skips_task_and_wakes(world):
    from autopwn.db.tables import AgentSession, Approval, ToolRun
    from autopwn.domain.agent_plan import Klass, from_dict_plan
    from autopwn.services import approvals, tool_runs
    from tests.services.test_agent import NO_DNS, running
    from tests.services.test_findings import found

    (fid,) = found(world, "ana", ("10.0.0.5", 80, 7.5))
    sid = running(world, "ana", klass=Klass.INTRUSIVE, tool="validate_finding", targets=["10.0.0.5"])
    run = tool_runs.submit(
        world.core, world.actor("ana"), sid, "validate_finding",
        {"targets": ["10.0.0.5"], "finding_id": fid}, resolver=NO_DNS,
    )
    approvals.decide(world.core, world.actor("sam"), run.approval_id, False, "not now")
    with world.core.db.session() as s:
        assert s.get(ToolRun, run.id).status == "denied"
        plan = from_dict_plan(s.get(AgentSession, sid).plan)
        assert plan.phases[0].tasks[0].status.value == "skipped"

    (fid2,) = found(world, "ana", ("10.0.0.6", 80, 7.5), scan="s2")
    sid2 = running(world, "ana", klass=Klass.INTRUSIVE, tool="validate_finding", targets=["10.0.0.6"])
    run2 = tool_runs.submit(
        world.core, world.actor("ana"), sid2, "validate_finding",
        {"targets": ["10.0.0.6"], "finding_id": fid2}, resolver=NO_DNS,
    )
    world.change(Approval, run2.approval_id, created_at=world.core.clock() - approvals.EXPIRE_AFTER - 60)
    assert approvals.expire(world.core) == 1
    with world.core.db.session() as s:
        assert s.get(ToolRun, run2.id).status == "cancelled"
        plan2 = from_dict_plan(s.get(AgentSession, sid2).plan)
        assert plan2.phases[0].tasks[0].status.value == "skipped"


def test_system_services_includes_mcp():
    from autopwn.services import system

    assert "mcp" in system.SERVICES
