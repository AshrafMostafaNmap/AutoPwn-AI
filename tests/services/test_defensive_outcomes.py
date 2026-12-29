"""TDD tests for Blue Team defensive outcome tracking and Before-vs-After resilience delta (Track 2.2)."""
from __future__ import annotations

import json

import pytest
from sqlalchemy import select

from autopwn.db.tables import AuditEvent, EvidenceRow, FindingRow
from autopwn.services import findings
from autopwn.services.errors import Conflict, Forbidden, Invalid, NotFound
from tests.services.test_findings import found


def test_defensive_outcome_persistence_nullable_scan_and_resilience_delta(world):
    [fid] = found(world, "ana", ("10.0.0.5", 80, 9.1))
    # Simulate an agent-originated finding with last_seen_scan=None (nullable scan_id invariant)
    with world.core.db.session() as s:
        row = s.get(FindingRow, fid)
        row.source = "agent"
        row.last_seen_scan = None

    sam = world.actor("sam")
    ana = world.actor("ana")
    vic = world.actor("vic")

    # Viewer and student cannot write defensive outcomes (viewer strictly read-only)
    with pytest.raises(Forbidden):
        findings.record_defensive_outcome(world.core, vic, fid, "logged")
    with pytest.raises(Forbidden):
        findings.record_defensive_outcome(world.core, ana, fid, "logged")
    # Classmate and outsider get NotFound
    with pytest.raises(NotFound):
        findings.record_defensive_outcome(world.core, world.actor("ben"), fid, "logged")
    with pytest.raises(NotFound):
        findings.record_defensive_outcome(world.core, world.actor("sue"), fid, "logged")

    # Validation errors
    with pytest.raises(Invalid):
        findings.record_defensive_outcome(world.core, sam, fid, "unknown_state")
    with pytest.raises(Invalid):
        findings.record_defensive_outcome(world.core, sam, fid, "detected", detection_latency_s=-5.0)
    with pytest.raises(Invalid):
        findings.record_defensive_outcome(world.core, sam, fid, "detected", attack_techniques=["NOT-ATT&CK"])

    # 1st assessment (baseline: missed)
    first = findings.record_defensive_outcome(
        world.core, sam, fid, "missed",
        new_cycle=True,
        detection_latency_s=180.0,
        detection_rule="none",
        tuning_notes="No SIEM rule fired during initial test",
        attack_techniques=["t1190", "T1190"],
    )
    assert first.outcome == "missed"
    assert first.scan_id is None
    assert first.attack_techniques == ["T1190"]
    # Stored content-addressed payload matches SHA-256
    stored = json.loads(world.core.files.read(first.sha256).decode())
    assert stored["outcome"] == "missed" and stored["attack_techniques"] == ["T1190"]

    detail1 = findings.get(world.core, ana, fid)
    assert len(detail1.defensive_outcomes) == 1
    assert detail1.resilience_delta is None
    assert detail1.defensive_outcomes[0].cycle == 1

    # Advance clock and record 2nd assessment after Blue Team tuning & retest
    world.clock.now += 600
    second = findings.record_defensive_outcome(
        world.core, world.actor("root"), fid, "prevented",
        new_cycle=True,
        detection_latency_s=12.5,
        detection_rule="WAF-SQLi-Block-01",
        tuning_notes="Blocked at WAF + SIEM high-priority alert in 12.5s",
        attack_techniques=["T1190", "T1059.004"],
    )
    assert second.outcome == "prevented"

    detail2 = findings.get(world.core, vic, fid)
    assert [d.outcome for d in detail2.defensive_outcomes] == ["prevented", "missed"]
    delta = detail2.resilience_delta
    assert delta is not None
    assert delta.first_outcome == "missed"
    assert delta.latest_outcome == "prevented"
    assert delta.improved is True
    assert delta.result == delta.previous_cycle.result == "improved"
    assert delta.latency_delta_s == pytest.approx(-167.5)
    assert delta.assessments == 2

    # EvidenceRow and AuditEvent rows exist without any new DB tables
    with world.core.db.session() as s:
        ev_rows = s.scalars(select(EvidenceRow).where(EvidenceRow.finding_id == fid, EvidenceRow.kind == "defensive_outcome")).all()
        assert len(ev_rows) == 2
        audits = s.scalars(select(AuditEvent).where(AuditEvent.action == "finding.defensive_outcome")).all()
        assert len(audits) == 2
        assert audits[-1].data["outcome"] == "prevented"


def test_corrections_are_not_cycles_and_latest_regression_stays_visible(world):
    [fid] = found(world, "ana", ("10.0.0.5", 22, 7.5))

    def record(outcome="detected", latency=None, **options):
        return findings.record_defensive_outcome(world.core, world.actor("sam"), fid, outcome,
                                                 detection_latency_s=latency, **options)

    legacy = record(latency=1.0)
    world.clock.now += 60
    first = record(latency=95.0, new_cycle=True)
    world.clock.now += 120
    corrected = record(latency=180.0, revises=first.sha256)
    assert corrected.cycle == first.cycle == 1
    assert corrected.revision == 2 and corrected.revises == first.sha256
    assert legacy.cycle is None
    with pytest.raises(Conflict):
        record(latency=15.0, revises=first.sha256)
    with pytest.raises(Conflict):
        record(latency=15.0, revises=legacy.sha256)
    assert findings.get(world.core, world.actor("sam"), fid).resilience_delta is None

    world.clock.now += 120
    record(latency=15.0, new_cycle=True)
    world.clock.now += 120
    third = record(latency=60.0, new_cycle=True)
    delta = findings.get(world.core, world.actor("sam"), fid).resilience_delta
    assert delta is not None and delta.assessments == 3
    assert delta.result == "improved" and delta.latency_delta_s == -120.0
    assert delta.previous_cycle.result == "regressed" and delta.previous_cycle.latency_delta_s == 45.0
    assert findings.latest_defensive([corrected, third]).sha256 == third.sha256


@pytest.mark.parametrize(("outcome", "latency", "result"), [
    ("responded", 110, "mixed"),
    ("alerted", 15, "mixed"),
    ("detected", 95, "unchanged"),
    ("detected", None, "insufficient_data"),
    ("responded", None, "improved"),
])
def test_assessment_comparison_handles_independent_metrics(world, outcome, latency, result):
    [fid] = found(world, "ana", ("10.0.0.5", 22, 7.5))
    sam = world.actor("sam")
    findings.record_defensive_outcome(world.core, sam, fid, "detected", detection_latency_s=95.0, new_cycle=True)
    findings.record_defensive_outcome(world.core, sam, fid, outcome, detection_latency_s=latency, new_cycle=True)
    delta = findings.get(world.core, sam, fid).resilience_delta
    assert delta is not None and delta.result == result
    assert delta.improved == (result == "improved")
    assert delta.latency_delta_s == (None if latency is None else latency - 95)
