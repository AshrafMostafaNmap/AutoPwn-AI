"""What every stage has in common: rules of engagement, bookkeeping, immediate storage, failures."""
from __future__ import annotations

from datetime import datetime
from zoneinfo import ZoneInfo

import pytest

from autopwn.adapters import AdapterJob, AdapterResult
from autopwn.adapters.runner import CommandResult
from autopwn.domain import Observation, RulesOfEngagement, RunStatus, TimeWindow
from autopwn.pipeline import Stage, StageOutput, run_stage
from autopwn.pipeline.base import run_adapter


class Fake:
    """An adapter that gives these results in turn (the last one again and again). An exception is raised."""

    def __init__(self, name, *results):
        self.name, self.results, self.calls = name, list(results), 0

    def run(self, job, limits=None, *, vault=None, cancelled=None):
        self.calls += 1
        result = self.results.pop(0) if len(self.results) > 1 else self.results[0]
        if isinstance(result, Exception):
            raise result
        return result


def ok(items=1):
    return AdapterResult("x", rows=[{"n": i} for i in range(items)])


FAILED = AdapterResult("x", error="exit 1")


class Collect(Stage):
    name, technique = "enumeration", "port_scan"

    def __init__(self, *adapters):
        self.adapters = adapters

    def execute(self, inputs, ctx):
        rows, statuses = [], {}
        for adapter in self.adapters:
            result, statuses[adapter.name] = run_adapter(adapter, AdapterJob(inputs), ctx)
            rows += result.rows
        return StageOutput(rows, statuses)


def test_a_completed_stage_is_stored_and_recorded(make_ctx):
    events = []
    ctx = make_ctx(emit=lambda kind, **f: events.append(kind))
    run, out = run_stage(Collect(Fake("a", ok(2)), Fake("b", ok())), [], ctx)
    assert run.status is RunStatus.COMPLETED and run.items == 3 and run.started_at and run.finished_at
    assert run.adapters == {"a": "completed", "b": "completed"} and ctx.sink.items["enumeration"] == out.items
    assert events == ["stage.started", "stage.finished"] and ctx.scan.stage("enumeration") is run
    assert ctx.sink.events == [("enumeration", "running"), ("enumeration", "completed")]


def test_a_failing_scanner_makes_the_stage_partial_and_the_rest_counts(make_ctx):
    ctx = make_ctx()
    run, _ = run_stage(Collect(Fake("a", ok(2)), Fake("b", FAILED), Fake("c", RuntimeError("adapter bug")),
                               Fake("d", AdapterResult("d", skipped="not configured"))), [], ctx)
    assert run.status is RunStatus.PARTIAL and len(ctx.sink.items["enumeration"]) == 2
    assert run.adapters["b"] == "failed: exit 1" and "adapter bug" in run.adapters["c"]
    assert run.adapters["d"] == "skipped: not configured"


def test_a_scanner_stopped_early_keeps_its_results_and_says_so(make_ctx):
    run, _ = run_stage(Collect(Fake("a", AdapterResult("a", rows=[{}], partial="timed out"))), [], make_ctx())
    assert run.status is RunStatus.PARTIAL and run.items == 1 and run.adapters["a"] == "partial: timed out"


def test_a_skipped_optional_scanner_does_not_make_the_stage_partial(make_ctx):
    run, _ = run_stage(Collect(Fake("a", ok()), Fake("b", AdapterResult("b", skipped="not configured"))), [], make_ctx())
    assert run.status is RunStatus.COMPLETED


def test_all_scanners_failing_fails_the_stage_and_stores_nothing(make_ctx):
    ctx = make_ctx()
    run, _ = run_stage(Collect(Fake("a", FAILED)), [], ctx)
    assert run.status is RunStatus.FAILED and "a failed: exit 1" in run.error and "enumeration" not in ctx.sink.items


def test_an_exception_in_a_stage_is_contained(make_ctx):
    class Broken(Stage):
        name = "normalize"

        def execute(self, inputs, ctx):
            raise ValueError("bad input")
    run, out = run_stage(Broken(), [], make_ctx())
    assert run.status is RunStatus.FAILED and run.error == "ValueError: bad input" and out.items == []


def test_a_crash_is_tried_again_a_timeout_is_not(make_ctx):
    flaky = Fake("a", ConnectionError("crashed"), ok())
    run, _ = run_stage(Collect(flaky), [], make_ctx())
    assert run.status is RunStatus.COMPLETED and flaky.calls == 2
    slow = Fake("a", AdapterResult("a", error="timed out", command=CommandResult(False, "nmap", timed_out=True)))
    run_stage(Collect(slow), [], make_ctx())
    assert slow.calls == 1


def test_the_rules_of_engagement_gate_the_stage(make_ctx):
    run, _ = run_stage(Collect(Fake("a", ok())), [], make_ctx(roe=RulesOfEngagement(allowed=["discovery"])))
    assert run.status is RunStatus.SKIPPED and "port_scan" in run.note
    ctx = make_ctx()
    ctx.scan.techniques = ["discovery"]
    run, _ = run_stage(Collect(Fake("a", ok())), [], ctx)
    assert run.status is RunStatus.SKIPPED and run.note == "not part of this scan"


def test_the_testing_window_stops_only_stages_that_touch_targets(make_ctx):
    saturday = datetime(2026, 12, 5, 10, 0, tzinfo=ZoneInfo("UTC")).timestamp()
    ctx = make_ctx(window=TimeWindow([0, 1, 2, 3, 4]), clock=lambda: saturday)
    run, _ = run_stage(Collect(Fake("a", ok())), [], ctx)
    assert run.status is RunStatus.SKIPPED and "testing window" in run.error
    quiet = Collect(Fake("a", ok()))
    quiet.technique = ""
    assert run_stage(quiet, [], ctx)[0].status is RunStatus.COMPLETED


def test_cancelling_keeps_what_the_stage_already_found(make_ctx):
    run, _ = run_stage(Collect(Fake("a", ok())), [], make_ctx(cancelled=lambda: True))
    assert run.status is RunStatus.CANCELLED and run.items == 0
    first = Fake("a", ok())
    ctx = make_ctx(cancelled=lambda: first.calls > 0)
    run, _ = run_stage(Collect(first, Fake("b", ok())), [], ctx)
    assert run.status is RunStatus.CANCELLED and run.adapters == {"a": "completed", "b": "skipped: cancelled"}
    assert len(ctx.sink.items["enumeration"]) == 1


def test_stages_check_the_scope_again(make_ctx):
    refused = []
    ctx = make_ctx(emit=lambda kind, **f: refused.append(f["target"]))
    assert ctx.in_scope(["10.0.0.5", "10.0.0.1", "10.0.0.0/8", "evil.example", "10.0.0.5"]) == ["10.0.0.5"]
    assert refused == ["10.0.0.1", "10.0.0.0/8", "evil.example"]


def test_running_a_stage_again_replaces_its_record(make_ctx):
    ctx = make_ctx()
    run_stage(Collect(Fake("a", FAILED)), [], ctx)
    run, _ = run_stage(Collect(Fake("a", ok())), [], ctx)
    assert run.status is RunStatus.COMPLETED and run.error == "" and len(ctx.scan.stages) == 1


def test_scanner_output_is_stored_and_linked_to_its_reports(make_ctx):
    """B5: every report can be traced to the exact output it came from."""
    command = CommandResult(True, "nmap", ["nmap", "-sV", "--", "10.0.0.5"], 0, "<nmaprun/>")
    result = AdapterResult("nse", findings=[Observation("nse", "r", "t", "10.0.0.5")], command=command)
    ctx = make_ctx()
    run_adapter(Fake("nse", result), AdapterJob(["10.0.0.5"]), ctx)
    (record,) = ctx.collected
    assert ctx.files[record.sha256] == b"<nmaprun/>" and result.findings[0].evidence == [record.sha256]
    assert record.command == "nmap -sV -- 10.0.0.5" and record.kind == "scanner_output"


@pytest.mark.parametrize("count", [0, 3])
def test_a_waiting_stage_keeps_its_items(make_ctx, count):
    class Wait(Stage):
        name = "validate"

        def execute(self, inputs, ctx):
            return StageOutput(list(range(count)), waiting=True)
    ctx = make_ctx()
    run, _ = run_stage(Wait(), [], ctx)
    assert run.status is RunStatus.AWAITING_APPROVAL and ctx.sink.items["validate"] == list(range(count))


@pytest.mark.parametrize("err", [
    "preflight failed: missing templates",
    "ValueError: invalid mode",
    "refused target '-x'",
    "OpenVAS not configured",
])
def test_run_adapter_skips_retry_on_deterministic_errors(make_ctx, err):
    adapter = Fake("a", AdapterResult("a", error=err), ok())
    res, status = run_adapter(adapter, AdapterJob(["10.0.0.5"]), make_ctx(retries=2, backoff=0.0))
    assert adapter.calls == 1 and res.error == err and status.startswith("failed:")


def test_keep_output_redacts_secrets_when_proxy_vault_present(make_ctx):
    from autopwn.domain.vault import Vault

    vault = Vault()
    tok = vault.tokenize("http://scan:supersecret@proxy:8080", kind="proxy")
    cmd = CommandResult(True, "httpx", ["httpx", "-http-proxy", "http://scan:supersecret@proxy:8080"], 0,
                        "proxy=http://scan:supersecret@proxy:8080\nok")
    res = AdapterResult("httpx", findings=[Observation("httpx", "r", "t", "10.0.0.5")], command=cmd)
    ctx = make_ctx(proxy_vault=vault)
    run_adapter(Fake("httpx", res), AdapterJob(["10.0.0.5"]), ctx)
    (record,) = ctx.collected
    stored = ctx.files[record.sha256].decode()
    assert "supersecret" not in stored and tok in stored
    assert "supersecret" not in record.command and tok in record.command
