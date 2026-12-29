"""Run a scan through its stages, or continue one (R2, B6).

A stage that finished in an earlier attempt is not run again: its stored output is the input of
the next one. A failed stage stops the scan and keeps everything before it. When a stage has
nothing to hand on, the scan ends early, completed.
"""
from __future__ import annotations

from typing import Any

from ..domain import STAGES, Asset, Finding, Observation, RunStatus, Scan, Service, StageRun, from_dict
from ..vulndb import CveMatcher
from .base import Stage, StageContext, run_stage
from .stages.discovery import DiscoveryStage
from .stages.enumeration import EnumerationStage
from .stages.evidence import EvidenceStage
from .stages.normalize import NormalizeStage
from .stages.risk import RiskStage
from .stages.scope import ScopeStage
from .stages.validate import ValidateStage
from .stages.vulnscan import VulnScanStage

DONE = frozenset({RunStatus.COMPLETED, RunStatus.PARTIAL, RunStatus.SKIPPED})
STOPS = frozenset({RunStatus.FAILED, RunStatus.CANCELLED, RunStatus.AWAITING_APPROVAL})
_ITEMS: dict[str, type | None] = {"scope": None, "discovery": Asset, "enumeration": Service, "vulnscan": Observation}


def build_stages(matcher: CveMatcher | None = None) -> dict[str, Stage]:
    stages = [ScopeStage(), DiscoveryStage(), EnumerationStage(), VulnScanStage(matcher), NormalizeStage(), ValidateStage(),
              RiskStage(), EvidenceStage()]
    return {s.name: s for s in stages}


def _stored(ctx: StageContext, stage: str) -> list[Any] | None:
    rows = ctx.sink.load(ctx.scan, stage)
    kind = _ITEMS.get(stage, Finding)
    return rows if rows is None or kind is None else [from_dict(kind, row) for row in rows]


def _finished(scan: Scan) -> RunStatus:
    """PARTIAL when a scanner failed, or the testing window closed before the end."""
    incomplete = any(s.status is RunStatus.PARTIAL or (s.status is RunStatus.SKIPPED and s.error) for s in scan.stages)
    return RunStatus.PARTIAL if incomplete else RunStatus.COMPLETED


def _redo(run: StageRun | None) -> bool:
    """A finished stage is kept, except one that only the closed testing window skipped."""
    return run is None or run.status not in DONE or (run.status is RunStatus.SKIPPED and bool(run.error))


def run_scan(ctx: StageContext, stages: dict[str, Stage]) -> Scan:
    """Returns the scan with its final status; it also ends as awaiting approval."""
    scan = ctx.scan
    scan.status = RunStatus.RUNNING
    data: list[Any] = list(scan.targets)
    fresh = False                                               # True once a stage ran: what comes after it is out of date
    for name in STAGES:
        previous = scan.stage(name)
        if fresh or _redo(previous):
            if not fresh and previous and previous.status is RunStatus.AWAITING_APPROVAL:
                data = _stored(ctx, name) or data               # go on from the verdicts it already has
            fresh = True
            run, out = run_stage(stages[name], data, ctx)
            if run.status in STOPS:
                scan.status = run.status
                return scan
            produced = None if run.status is RunStatus.SKIPPED else out.items
        else:
            produced = _stored(ctx, name)
        if produced is not None:                                # a skipped stage hands its input on
            data = produced
        if not data:
            break
    scan.status = _finished(scan)
    return scan
