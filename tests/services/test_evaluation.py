"""Scoring a run against ground truth (T9.15, G85)."""
from __future__ import annotations

from autopwn.db.findings import Origin, move, record_observations
from autopwn.db.tables import ScanRow
from autopwn.domain import Observation
from autopwn.domain.finding_state import Event
from autopwn.pipeline.stages.normalize import normalize
from autopwn.services import evaluation
from autopwn.services.core import Actor

GROUND = {"hosts": {
    "10.0.0.5": {"confirmed": ["git-exposure"]},
    "10.0.0.11": {"confirmed": ["anonymous-ftp"]},
    "10.0.0.13": {"confirmed": ["redis-unauthenticated"]},
}}


def test_score_is_guarded_and_correct():
    expected = {"a:x", "b:y", "c:z"}
    m = evaluation.score(expected, present={"a:x", "b:y", "d:w"}, confirmed={"a:x"},
                         reported=4, tokens=800, refusals=1, requests=5)
    assert m.expected == 3 and m.found == 2 and m.confirmed == 1
    assert m.recall == round(1 / 3, 3) and m.precision == 0.25 and m.tokens_per_confirmed == 800.0 and m.refusal_rate == 0.2
    empty = evaluation.score(set(), set(), set(), reported=0, tokens=0, refusals=0, requests=0)
    assert empty.recall == 0.0 and empty.precision is None and empty.tokens_per_confirmed is None and empty.refusal_rate is None


def test_collect_reads_the_lab(world):
    with world.core.db.session() as s:
        s.add(ScanRow(id="s1", lab_id="web", requested_by="sam", status="completed"))
        s.flush()
        reports = [
            Observation("nuclei", "git-config", "Git exposed", "10.0.0.5", 80, severity="medium", url="http://10.0.0.5/.git/config"),
            Observation("nse", "nse:ftp-anon:x", "Anonymous FTP login allowed", "10.0.0.11", 21, severity="medium", cvss=5.3),
        ]
        recorded = record_observations(s, Origin("web", "sam", "pipeline", scan_id="s1"), normalize(reports))
        move(s, recorded[0].row, Event.VALIDATED, actor="pipeline")    # git-exposure confirmed; ftp only detected
    metrics = evaluation.collect(world.core, Actor("sam", "sam", "supervisor"), "web", GROUND)
    assert metrics.expected == 3 and metrics.found == 2 and metrics.confirmed == 1    # redis not present; ftp not validated
    assert metrics.recall == round(1 / 3, 3) and metrics.reported == 2
    assert metrics.scope == "lab_inventory"
    assert (metrics.refusals, metrics.requests, metrics.refusal_rate) == (None, None, None)
    with world.core.db.session() as s:
        s.add(ScanRow(id="s2", lab_id="web", requested_by="sam", status="completed",
                      targets_resolved={"10.0.0.0/28": ["10.0.0.0/28"]}))
        s.flush()
        recorded = record_observations(s, Origin("web", "sam", "pipeline", scan_id="s2"), normalize(reports[:1]))
        finding = recorded[0].row
        # A confirmation from an earlier run is not a confirmation in this run.
        assert finding.status == "validated"
    selected = evaluation.collect(world.core, world.actor("sam"), "web", GROUND, scan_id="s2")
    assert (selected.scope, selected.scan_id, selected.expected, selected.reported, selected.confirmed) == ("scan", "s2", 3, 1, 0)
    assert selected.tokens is None
    with world.core.db.session() as s:
        from autopwn.db.tables import FindingEvent
        s.add(FindingEvent(finding_id=finding.id, scan_id="s2", actor="pipeline", reason="confirmed: synthetic check",
                           from_status="validated", to_status="validated"))
    selected = evaluation.collect(world.core, world.actor("sam"), "web", GROUND, scan_id="s2")
    assert selected.found == selected.confirmed == 1
