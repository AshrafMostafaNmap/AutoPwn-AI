"""The worker's side of a scan (R2, R3, R4, A8, S12). Stages that touch the network are replaced."""
from __future__ import annotations

import pytest
from sqlalchemy import func, select

from autopwn.db.tables import (
    Alert,
    Approval,
    EventRow,
    EvidenceRow,
    FindingRow,
    Lab,
    LabAccess,
    ObservationRow,
    ScanRow,
    User,
)
from autopwn.domain import Asset, Observation, Service
from autopwn.pipeline import Stage, StageOutput, build_stages
from autopwn.services import scans
from autopwn.services.scans import ScanRequest
from autopwn.worker import scans as job

FTP = Observation("nse", "nse:ftp-anon:x", "Anonymous FTP login allowed", "10.0.0.5", 21, severity="medium", cvss=5.3,
                  data={"output": "Anonymous FTP login allowed"})


class Fake(Stage):
    def __init__(self, name, technique, items, calls):
        self.name, self.technique, self.items, self.calls = name, technique, items, calls

    def execute(self, inputs, ctx):
        self.calls.append(self.name)
        if callable(self.items):
            return self.items(ctx)
        return StageOutput(self.items)


@pytest.fixture
def fakes(world, monkeypatch):
    """(calls, stages): the stages every job in this test uses."""
    calls, stages = [], build_stages()
    for name, technique, items in (("discovery", "discovery", [Asset("10.0.0.5")]),
                                   ("enumeration", "port_scan", [Service("10.0.0.5", 21, name="ftp")]), ("vulnscan", "vuln_scan", [FTP])):
        stages[name] = Fake(name, technique, items, calls)
    monkeypatch.setattr(job, "stages", lambda core: stages)
    monkeypatch.setattr(job, "CHECK_EVERY", 0.0)
    return calls, stages


def start(world, who="sam"):
    return scans.request(world.core, world.actor(who), ScanRequest("web", ["web.lab"])).id


def count(world, table):
    return world.rows(select(func.count()).select_from(table))[0]


def decide(world, status):
    (approval,) = world.rows(select(Approval).where(Approval.status == "pending"))
    world.change(Approval, approval.id, status=status)


def test_a_scan_waits_for_its_approval_without_holding_the_worker(world, fakes):
    """F3, S12."""
    calls, _ = fakes
    scan_id = start(world)
    assert job.run(world.core, scan_id) == "awaiting_approval"
    (approval,) = world.rows(select(Approval))
    assert (approval.technique, approval.target, approval.requested_by, approval.status) == ("anonymous-ftp", "10.0.0.5", "sam", "pending")
    assert job.run(world.core, scan_id) == "awaiting_approval" and count(world, Approval) == 1      # still no answer
    decide(world, "denied")
    assert job.run(world.core, scan_id) == "completed" and calls == ["discovery", "enumeration", "vulnscan"]
    scan, stages = scans.get(world.core, world.actor("sam"), scan_id)
    assert scan.finished_at and scan.started_at and [s.stage for s in stages][-1] == "evidence"
    assert count(world, FindingRow) == 1 and count(world, EvidenceRow) == 1


def test_the_same_message_twice_runs_the_scan_once(world, fakes):
    """R2."""
    calls, _ = fakes
    scan_id = start(world)
    job.run(world.core, scan_id)
    decide(world, "denied")
    job.run(world.core, scan_id)
    calls.clear()
    assert job.run(world.core, scan_id) == "completed" and calls == [] and count(world, ObservationRow) == 1
    assert job.run(world.core, "no-such-scan") == "missing"


def test_two_workers_never_run_the_same_scan(world, fakes):
    scan_id = start(world)
    world.core.redis.set(f"autopwn:scan:{scan_id}", "1", ex=60)
    with pytest.raises(job.Busy):
        job.run(world.core, scan_id)
    world.core.redis.delete(f"autopwn:scan:{scan_id}")                  # the other one died and its lock ran out
    world.change(ScanRow, scan_id, status="running")
    assert job.run(world.core, scan_id) == "awaiting_approval" and world.core.redis.keys("autopwn:scan:*") == []


def test_a_students_second_scan_waits_for_the_first(world, fakes):
    first = start(world, "ana")
    world.change(ScanRow, first, status="running")
    with pytest.raises(job.Busy):
        job.run(world.core, start(world, "ana"))


def test_cancelling_a_running_scan_stops_it_and_keeps_what_it_found(world, fakes):
    calls, stages = fakes
    scan_id = start(world)

    def cancelled_meanwhile(ctx):
        scans.cancel(world.core, world.actor("sam"), scan_id)
        assert ctx.cancelled()
        return StageOutput([Service("10.0.0.5", 21)])
    stages["enumeration"].items = cancelled_meanwhile
    assert job.run(world.core, scan_id) == "cancelled" and calls == ["discovery", "enumeration"]
    _, runs = scans.get(world.core, world.actor("sam"), scan_id)
    assert [r.status for r in runs] == ["completed", "completed", "cancelled"]


def test_a_scan_cancelled_before_it_started_never_runs(world, fakes):
    calls, _ = fakes
    scan_id = start(world)
    world.change(ScanRow, scan_id, cancel_requested=True)
    assert job.run(world.core, scan_id) == "cancelled" and calls == []


@pytest.mark.parametrize("table,key,change,message", [
    (Lab, "web", {"authorization": None}, "no authorization"), (User, "ana", {"active": False}, "not active"),
    (LabAccess, ("web", "ana"), {"slice": ["10.0.0.6"]}, "not in your part of the lab")])
def test_what_changed_since_the_request_counts(world, fakes, table, key, change, message):
    calls, _ = fakes
    scan_id = start(world, "ana")
    world.change(table, key, **change)
    assert job.run(world.core, scan_id) == "failed" and calls == []
    assert message in world.rows(select(ScanRow.error))[0]


def test_a_technique_taken_away_is_skipped(world, fakes):
    calls, _ = fakes
    scan_id = start(world, "ana")
    world.change(LabAccess, ("web", "ana"), permissions={"vuln_scan": False})
    assert job.run(world.core, scan_id) == "completed" and calls == ["discovery", "enumeration"]


def test_worker_context_enforces_effective_permission_overrides(world, fakes):
    from autopwn.services import permissions

    calls, _ = fakes
    scan_id = start(world, "ana")
    permissions.set_user_permission(world.core, world.actor("root"), "ana", "scans.start", effect="deny")
    assert job.run(world.core, scan_id) == "failed" and calls == []
    assert "no longer allowed" in world.rows(select(ScanRow.error))[0]


def test_a_bug_fails_the_scan_with_its_reason(world, fakes, monkeypatch):
    def broken(ctx, stages):
        raise RuntimeError("bug")
    monkeypatch.setattr(job, "run_scan", broken)
    scan_id = start(world)
    assert job.run(world.core, scan_id) == "failed" and world.rows(select(ScanRow.error)) == ["RuntimeError: bug"]


def test_the_dashboard_hears_about_every_step(world, fakes):
    listener = world.core.redis.pubsub()
    listener.subscribe("autopwn:events")
    job.run(world.core, start(world))
    kinds = [e.kind for e in world.rows(select(EventRow).order_by(EventRow.id))]
    assert kinds[0] == "scan.started" and kinds[-1] == "scan.waiting" and "stage.finished" in kinds
    heard = [m for m in iter(lambda: listener.get_message(timeout=0), None) if m["type"] == "message"]
    assert len(heard) == len(kinds)


def test_a_second_scan_that_does_not_see_it_says_so_and_a_failed_scanner_does_not(world, fakes):
    """02 section 5, from the request to the state of the finding."""
    _, stages = fakes
    job.run(world.core, start(world))
    decide(world, "denied")
    stages["vulnscan"].items = lambda ctx: StageOutput([], {"nse": "failed: crashed"})
    job.run(world.core, start(world))
    assert world.rows(select(FindingRow.status)) == ["detected"]
    stages["vulnscan"].items = lambda ctx: StageOutput([], {"nse": "completed"})
    job.run(world.core, start(world))
    assert world.rows(select(FindingRow.status)) == ["not_observed"]
    assert [a.kind for a in world.rows(select(Alert).order_by(Alert.id))] == ["approval_requested", "scan_failed"]


def test_ports_seen_before_are_always_looked_at_again(world, fakes):
    _, stages = fakes
    seen = []

    def remember(ctx):
        seen.append(ctx.known_ports)
        return StageOutput([Service("10.0.0.5", 50021, name="ftp")])
    stages["enumeration"].items = remember
    job.run(world.core, start(world))
    job.run(world.core, start(world))
    assert seen == [[], [50021]]


def test_worker_context_tokenizes_proxy_url_when_configured(world):
    from dataclasses import replace

    patched_core = replace(world.core, settings=replace(world.core.settings, proxy_url="http://proxy:8080"))
    scan_id = start(world)
    ctx = job._context(patched_core, scan_id)
    assert ctx.proxy_url.startswith("«secret:proxy.") and ctx.proxy_vault is not None
    raw = ctx.proxy_vault.inject(ctx.proxy_url)
    assert f"//{scan_id}:" in raw and "@proxy:8080" in raw


def test_only_worker_uses_token_and_never_deletes_another_workers_lock(world):
    scan_id = start(world)
    with job._only_worker(world.core, scan_id):
        val = world.core.redis.get(job.lock_key(scan_id))
        assert val is not None and val not in ("1", b"1")
        # Simulate another worker stealing the lock after TTL expiry
        world.core.redis.set(job.lock_key(scan_id), "other-worker-token", ex=60)
    assert world.core.redis.get(job.lock_key(scan_id)) in ("other-worker-token", b"other-worker-token")


def test_worker_app_disposes_engine_on_process_init_and_reuses_governor(world, monkeypatch):
    monkeypatch.setenv("AUTOPWN_REDIS_URL", "redis://127.0.0.1:6379/0")
    from autopwn.domain import Limits, profile_named
    from autopwn.worker import app as worker_app
    from autopwn.worker.tools import runner

    disposed: list[bool] = []

    class _FakeEngine:
        def dispose(self, *, close: bool = True):
            disposed.append(close)

    class _FakeCore:
        db = type("DB", (), {"engine": _FakeEngine()})()

    monkeypatch.setattr(worker_app, "core", lambda: _FakeCore())
    worker_app._on_process_init()
    assert disposed == [False]

    runner.reset_governor()
    l1 = Limits(profile_named("balanced"))
    l2 = Limits(profile_named("quiet"))
    g1a = runner.get_governor(world.core, limits=l1)
    g1b = runner.get_governor(world.core, limits=l1)
    g2 = runner.get_governor(world.core, limits=l2)
    assert g1a is g1b
    assert g1a is not g2
