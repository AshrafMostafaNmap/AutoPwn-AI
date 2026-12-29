"""What every stage has in common (docs/architecture/01-system.md section 3).

A stage turns typed input into typed output and touches only addresses. `run_stage` adds the
rest, so it is the same everywhere:

* a technique the scan did not ask for, or the rules of engagement forbid, skips the stage;
  so does a closed testing window, for the stages that touch targets;
* the output goes to the sink the moment the stage ends, in one unit of work (B6);
* a failing scanner makes the stage PARTIAL and the other results count; an exception makes it
  FAILED. Neither propagates.
"""
from __future__ import annotations

import time
from abc import ABC, abstractmethod
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import Any, ClassVar, Protocol

from ..adapters import AdapterJob, AdapterResult, ScannerAdapter
from ..adapters.governor import Governor
from ..domain import (
    Criticality,
    Evidence,
    Exposure,
    Finding,
    RulesOfEngagement,
    RunStatus,
    Scan,
    StageRun,
    TimeWindow,
    to_dict,
)
from ..domain.scope import Scope
from ..domain.vault import Vault


class StageSink(Protocol):
    """Where stage state and output go."""

    def started(self, scan: Scan, run: StageRun) -> None: ...

    def finished(self, scan: Scan, run: StageRun, items: list[Any] | None, evidence: list[Evidence]) -> None:
        """Store the run with everything it produced, all or nothing. `items` is None when it did not run."""

    def load(self, scan: Scan, stage: str) -> list[Any] | None:
        """The stored items of a stage as plain JSON values, None when there are none."""


class FileStore(Protocol):
    def put(self, data: bytes) -> str:
        """Store bytes under their SHA-256 and return it."""


class MemorySink:
    """For tests and local runs. Keeps items as JSON values, like the database does."""

    def __init__(self) -> None:
        self.items: dict[str, list[Any]] = {}
        self.evidence: list[Evidence] = []
        self.events: list[tuple[str, str]] = []

    def started(self, scan, run):
        self.events.append((run.stage, run.status.value))

    def finished(self, scan, run, items, evidence):
        self.events.append((run.stage, run.status.value))
        self.evidence += evidence
        if items is not None:
            self.items[run.stage] = to_dict(items)

    def load(self, scan, stage):
        return self.items.get(stage)


# approve(finding, check) -> True (approved), False (denied or expired), None (asked, no answer yet)
Approver = Callable[[Finding, str], bool | None]


@dataclass
class StageContext:
    scan: Scan
    scope: Scope
    files: FileStore
    sink: StageSink = field(default_factory=MemorySink)
    roe: RulesOfEngagement = field(default_factory=RulesOfEngagement)
    window: TimeWindow | None = None
    criticality: dict[str, Criticality] = field(default_factory=dict)       # by address; a missing one is not set
    exposure: Exposure | None = None
    known_ports: list[int] = field(default_factory=list)                    # seen open in this lab before: always checked again
    governor: Governor = field(default_factory=Governor)
    approve: Approver = lambda finding, check: None
    approve_every_check: bool = False                                       # a student whose validation needs approval
    cancelled: Callable[[], bool] = lambda: False
    emit: Callable[..., None] = lambda kind, **fields: None
    clock: Callable[[], float] = time.time
    sleep: Callable[[float], None] = time.sleep
    retries: int = 1                                                        # extra tries of a failing scanner
    backoff: float = 2.0
    proxy_url: str = ""                                                     # Vault placeholder for ProxyGate
    proxy_vault: Vault | None = None                                        # injected into runner at Popen only
    collected: list[Evidence] = field(default_factory=list)                 # by the running stage

    def in_scope(self, addresses: Iterable[str]) -> list[str]:
        """Checked again right before touching anything: a stage never trusts its input."""
        allowed = []
        for address in dict.fromkeys(addresses):
            decision = self.scope.check([address])
            if decision.allowed:
                allowed.append(address)
            else:
                self.emit("scope.refused", target=address, reason=decision.reason)
        return allowed

    def keep(self, data: str, *, kind: str, source: str, **about: Any) -> str:
        """Store evidence and record what it is. Returns its SHA-256."""
        raw = data.encode()
        sha = self.files.put(raw)
        self.collected.append(Evidence(sha, len(raw), kind, source, **about))
        return sha


@dataclass
class StageOutput:
    items: list[Any] = field(default_factory=list)
    adapters: dict[str, str] = field(default_factory=dict)      # completed | partial: … | failed: … | skipped: …
    note: str = ""
    error: str = ""                                             # the stage refuses to go on
    waiting: bool = False                                       # for an approval; the items so far are kept

    @property
    def status(self) -> RunStatus:
        if self.error:
            return RunStatus.FAILED
        if self.waiting:
            return RunStatus.AWAITING_APPROVAL
        failed = [s for s in self.adapters.values() if s.startswith(("failed", "partial"))]
        worked = [s for s in self.adapters.values() if s.startswith(("completed", "partial"))]
        if failed and not worked and not self.items:
            return RunStatus.FAILED
        return RunStatus.PARTIAL if failed else RunStatus.COMPLETED


class Stage(ABC):
    name: ClassVar[str]
    technique: ClassVar[str] = ""                               # "" = it touches no target
    techniques: ClassVar[tuple[str, ...]] = ()                  # optional multi-technique gate (e.g. vuln_scan + web)

    @abstractmethod
    def execute(self, inputs: list[Any], ctx: StageContext) -> StageOutput: ...


_DETERMINISTIC_ERRORS = ("preflight", "valueerror", "refused target", "not configured")


def _is_deterministic(error: str) -> bool:
    low = error.lower()
    return any(needle in low for needle in _DETERMINISTIC_ERRORS)


def _try(adapter: ScannerAdapter, job: AdapterJob, ctx: StageContext) -> AdapterResult:
    try:
        return adapter.run(job, ctx.governor.limits, vault=ctx.proxy_vault, cancelled=ctx.cancelled)
    except Exception as e:                                      # a bug in one adapter must not stop the scan
        return AdapterResult(adapter.name, error=f"{type(e).__name__}: {e}")


def run_adapter(adapter: ScannerAdapter, job: AdapterJob, ctx: StageContext) -> tuple[AdapterResult, str]:
    """Run one scanner, again if it failed. Returns its result and one line about how it went."""
    if ctx.cancelled():
        return AdapterResult(adapter.name), "skipped: cancelled"
    res = _try(adapter, job, ctx)
    for attempt in range(ctx.retries):
        # a run that was stopped or failed deterministically would fail the same way again
        if (not res.error or ctx.cancelled() or _is_deterministic(res.error)
                or (res.command and res.command.timed_out)):
            break
        ctx.emit("scanner.retry", scanner=adapter.name, error=res.error)
        ctx.sleep(ctx.backoff * 2 ** attempt)
        res = _try(adapter, job, ctx)
    if res.skipped:
        return res, f"skipped: {res.skipped}"
    if res.error:
        return res, f"failed: {res.error}"[:300]
    _keep_output(res, job, ctx)
    return res, f"partial: {res.partial}"[:300] if res.partial else "completed"


def _keep_output(res: AdapterResult, job: AdapterJob, ctx: StageContext) -> None:
    """What the scanner printed is the evidence of every finding it produced (B5)."""
    if res.command is None or not res.command.stdout:
        return
    stdout = ctx.proxy_vault.redact(res.command.stdout) if ctx.proxy_vault else res.command.stdout
    raw_command = " ".join(res.command.argv)
    command = ctx.proxy_vault.redact(raw_command) if ctx.proxy_vault else raw_command
    sha = ctx.keep(stdout, kind="scanner_output", source=res.adapter, address=",".join(job.targets)[:255],
                   command=command[:2000], summary={"scanner": res.adapter, "results": res.found})
    for observation in res.findings:
        observation.evidence.append(sha)


def _refusal(stage: Stage, ctx: StageContext) -> tuple[RunStatus, str, str] | None:
    """(status, error, note) when the stage must not run."""
    if ctx.cancelled():
        return RunStatus.CANCELLED, "cancelled", ""
    needed = stage.techniques or ((stage.technique,) if stage.technique else ())
    if not needed:
        return None
    requested = [t for t in needed if t in ctx.scan.techniques]
    if not requested:
        return RunStatus.SKIPPED, "", "not part of this scan"
    if not any(ctx.roe.allows(t) for t in requested):
        return RunStatus.SKIPPED, "", f"'{requested[0]}' is not allowed by the rules of engagement"
    if ctx.window and not ctx.window.contains(ctx.clock()):
        return RunStatus.SKIPPED, "outside the lab's testing window", ""
    return None


def run_stage(stage: Stage, inputs: list[Any], ctx: StageContext) -> tuple[StageRun, StageOutput]:
    run = StageRun(stage.name, RunStatus.RUNNING, started_at=ctx.clock())
    ctx.scan.stages = [s for s in ctx.scan.stages if s.stage != stage.name] + [run]
    ctx.collected = []
    out, ran = StageOutput(), True
    if refused := _refusal(stage, ctx):
        run.status, run.error, run.note = refused
        ran = False
    else:
        ctx.sink.started(ctx.scan, run)
        ctx.emit("stage.started", stage=stage.name)
        try:
            out = stage.execute(inputs, ctx)
        except Exception as e:
            out = StageOutput(error=f"{type(e).__name__}: {e}"[:500])
        run.status, run.error, run.note = out.status, out.error, out.note
        if run.status is RunStatus.FAILED and not run.error:
            run.error = "; ".join(f"{a} {s}" for a, s in out.adapters.items() if s.startswith("failed"))
        if ctx.cancelled() and run.status is not RunStatus.FAILED:
            run.status = RunStatus.CANCELLED                    # what it found so far is stored all the same
    run.finished_at, run.items, run.adapters = ctx.clock(), len(out.items), out.adapters
    ctx.sink.finished(ctx.scan, run, out.items if ran and run.status is not RunStatus.FAILED else None, ctx.collected)
    ctx.emit("stage.finished", stage=stage.name, status=run.status.value, items=run.items, error=run.error)
    return run, out
