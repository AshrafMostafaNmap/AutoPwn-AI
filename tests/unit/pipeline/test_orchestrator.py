"""Stage order, early end, failure, and continuing a scan (R2, B6, D5)."""
from __future__ import annotations

import pytest

from autopwn.domain import (
    STAGES,
    Asset,
    Observation,
    RulesOfEngagement,
    RunStatus,
    Scan,
    Service,
    Verdict,
    from_dict,
    to_dict,
)
from autopwn.pipeline import Stage, StageOutput, build_stages, run_scan, validators

FTP = Observation("nse", "nse:ftp-anon:x", "Anonymous FTP login allowed", "10.0.0.5", 21, severity="medium", cvss=5.3)


class Fake(Stage):
    def __init__(self, name, technique, items, calls):
        self.name, self.technique, self.items, self.calls = name, technique, items, calls

    def execute(self, inputs, ctx):
        self.calls.append((self.name, list(inputs)))
        if isinstance(self.items, Exception):
            raise self.items
        return StageOutput(inputs if self.items is None else self.items)


@pytest.fixture
def world():
    """Real stages, with the ones that touch the network replaced. `calls`: what ran, with its input."""
    calls = []
    stages = build_stages()
    for name, technique, items in (("discovery", "discovery", [Asset("10.0.0.5")]),
                                   ("enumeration", "port_scan", [Service("10.0.0.5", 21, name="ftp")]),
                                   ("vulnscan", "vuln_scan", [FTP]), ("validate", "validation", None)):
        stages[name] = Fake(name, technique, items, calls)
    return stages, calls


def again(ctx, make_ctx, **kw):
    """The same scan in a new worker: everything it knows comes from what was stored."""
    return make_ctx(scan=from_dict(Scan, to_dict(ctx.scan)), sink=ctx.sink, **kw)


def test_the_stages_match_the_order_in_the_domain():
    assert tuple(build_stages()) == STAGES


def test_every_stage_runs_in_order(world, make_ctx):
    stages, calls = world
    ctx = make_ctx()
    scan = run_scan(ctx, stages)
    assert scan.status is RunStatus.COMPLETED and [s.stage for s in scan.stages] == list(STAGES)
    assert [name for name, _ in calls] == ["discovery", "enumeration", "vulnscan", "validate"]
    assert ctx.sink.items["evidence"][0]["risk_score"] == 5.3


@pytest.mark.parametrize("broken", ["enumeration", "vulnscan", "validate"])
def test_a_failed_scan_continues_from_the_failed_stage_with_the_same_input(world, make_ctx, broken):
    """D5: what earlier stages found comes back exactly as it was."""
    stages, calls = world
    good = stages[broken]
    stages[broken] = Fake(broken, good.technique, RuntimeError("the worker died"), calls)
    ctx = make_ctx()
    assert run_scan(ctx, stages).status is RunStatus.FAILED
    assert ctx.scan.stage(broken).error == "RuntimeError: the worker died"
    failed = calls[-1]
    calls.clear()
    stages[broken] = good
    scan = run_scan(again(ctx, make_ctx), stages)
    assert scan.status is RunStatus.COMPLETED and calls[0] == failed
    assert [s.stage for s in scan.stages] == list(STAGES)


def test_a_finished_scan_delivered_twice_does_nothing(world, make_ctx):
    stages, calls = world
    ctx = make_ctx()
    run_scan(ctx, stages)
    calls.clear()
    assert run_scan(again(ctx, make_ctx), stages).status is RunStatus.COMPLETED and calls == []


def test_nothing_found_ends_the_scan_early(world, make_ctx):
    stages, calls = world
    stages["discovery"].items = []
    ctx = make_ctx()
    assert run_scan(ctx, stages).status is RunStatus.COMPLETED and len(calls) == 1
    assert run_scan(again(ctx, make_ctx), stages).status is RunStatus.COMPLETED and len(calls) == 1


def test_a_skipped_stage_hands_its_input_on(world, make_ctx):
    """Validation not allowed: the findings still get their risk and their evidence."""
    stages, calls = world
    ctx = make_ctx(roe=RulesOfEngagement(allowed=["port_scan", "vuln_scan"]))
    assert run_scan(ctx, stages).status is RunStatus.COMPLETED and len(ctx.sink.items["evidence"]) == 1
    name, inputs = calls[0]
    assert name == "enumeration" and "10.0.0.128/25" in inputs           # discovery was skipped: the approved ranges


def test_a_window_that_closed_leaves_the_scan_partial_and_it_can_go_on(world, make_ctx):
    from autopwn.domain import TimeWindow
    stages, calls = world
    window = TimeWindow(list(range(7)), "09:00", "17:00")
    day = 1_765_500_000 - 1_765_500_000 % 86400
    ctx = make_ctx(window=window, clock=lambda: day + 20 * 3600)
    assert run_scan(ctx, stages).status is RunStatus.PARTIAL and calls == []
    later = again(ctx, make_ctx, window=window, clock=lambda: day + 34 * 3600)
    assert run_scan(later, stages).status is RunStatus.COMPLETED and len(calls) == 4


def test_a_scan_waits_for_an_approval_and_goes_on_after_it(world, make_ctx, monkeypatch):
    """R3, S12: the worker returns at once; the answer starts the scan again at the same stage."""
    stages, calls = world
    stages["validate"] = build_stages()["validate"]
    checked = []

    def login(finding, ctx):
        checked.append(finding.title)
        return validators.CheckResult(Verdict.CONFIRMED, "yes")
    monkeypatch.setattr(validators, "VALIDATORS", (validators.Validator("login", "logs in", lambda f: True, login, intrusive=True),))
    ctx = make_ctx()
    assert run_scan(ctx, stages).status is RunStatus.AWAITING_APPROVAL and checked == []
    assert ctx.sink.items["validate"][0]["verdict"] is None
    calls.clear()
    later = again(ctx, make_ctx, approve=lambda finding, check: True)
    assert run_scan(later, stages).status is RunStatus.COMPLETED and calls == [] and len(checked) == 1
    assert later.sink.items["evidence"][0]["verdict"] == "confirmed"


def test_cancelling_stops_before_the_next_stage(world, make_ctx):
    stages, calls = world
    ctx = make_ctx(cancelled=lambda: len(calls) >= 2)
    assert run_scan(ctx, stages).status is RunStatus.CANCELLED
    assert len(calls) == 2 and "enumeration" in ctx.sink.items


def test_out_of_scope_targets_fail_before_any_network_use(world, make_ctx):
    """R12, B0."""
    stages, calls = world
    scan = run_scan(make_ctx(targets=["8.8.8.8", "10.0.0.1"]), stages)
    assert scan.status is RunStatus.FAILED and calls == []
    assert "8.8.8.8 is not in the lab's scope" in scan.stage("scope").error
