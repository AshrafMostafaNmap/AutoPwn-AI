"""One class per external scanner (rule B2).

An adapter knows how to call its scanner (`build_argv`, `stdin`), how long it may take and how
to read its output. Everything else is common and lives in `run`: refusing targets that look
like options (R5), availability, the runner, and keeping what a stopped scanner already found.
Scanners print what targets send them, so an adapter only reads it as data.
"""
from __future__ import annotations

import json
import re
from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, ClassVar

from ..domain import Asset, Limits, Observation, Service
from ..domain.rate import SCANNER_TIMEOUTS
from ..domain.vault import Vault
from . import runner
from .runner import CommandResult

_UNSAFE_TARGET = re.compile(r"^-|[\s\x00-\x1f]|^$")


def never() -> bool:
    return False


@dataclass
class AdapterJob:
    targets: list[str] = field(default_factory=list)
    options: dict[str, Any] = field(default_factory=dict)


@dataclass
class AdapterResult:
    adapter: str
    error: str = ""                     # it failed: nothing usable came out
    skipped: str = ""                   # it did not run, and that is fine: "not installed", "not configured"
    partial: str = ""                   # stopped early, but these results are real
    rows: list[dict] = field(default_factory=list)
    assets: list[Asset] = field(default_factory=list)
    services: list[Service] = field(default_factory=list)
    findings: list[Observation] = field(default_factory=list)
    command: CommandResult | None = None

    @property
    def ok(self) -> bool:
        return not self.error and not self.skipped

    @property
    def found(self) -> int:
        return len(self.findings or self.services or self.assets or self.rows)


class ScannerAdapter(ABC):
    name: ClassVar[str]
    binary: ClassVar[str]
    timeout_key: ClassVar[str]          # in domain.rate.DEFAULT_TIMEOUTS (rule B1)

    @abstractmethod
    def build_argv(self, job: AdapterJob, limits: Limits) -> list[str]: ...

    @abstractmethod
    def parse(self, res: CommandResult, job: AdapterJob) -> AdapterResult: ...

    def stdin(self, job: AdapterJob) -> str | None:
        return None

    def preflight(self) -> str:
        """Why it cannot run, or ""."""
        return ""

    def timeout(self, job: AdapterJob, limits: Limits) -> float:
        return limits.timeout(self.timeout_key)

    def progress(self, res: CommandResult) -> str:
        """How far a stopped run got, from the scanner's own statistics."""
        return ""

    def run(self, job: AdapterJob, limits: Limits | None = None, *, vault: Vault | None = None,
            cancelled: Callable[[], bool] = never) -> AdapterResult:
        limits = limits or Limits()
        if bad := [t for t in job.targets if _UNSAFE_TARGET.search(t)]:
            return AdapterResult(self.name, error=f"refused target {bad[0]!r}")
        if runner.which(self.binary) is None:
            return AdapterResult(self.name, skipped="not installed")
        if reason := self.preflight():
            return AdapterResult(self.name, error=reason)
        res = runner.run(self.binary, self.build_argv(job, limits), input_text=self.stdin(job),
                         timeout=self.timeout(job, limits), vault=vault, cancelled=cancelled)
        out = self.parse(res, job)
        out.command = res
        progress = self.progress(res) if res.timed_out else ""
        if not res.ok and not out.found and not progress:
            out.error = failure_text(res)
        elif res.incomplete and not out.error:
            stopped = res.error or "output was too long"
            out.partial = f"{stopped}, kept {out.found} result(s)" + (f", {progress}" if progress else "")
        return out


def failure_text(res: CommandResult) -> str:
    """The runner's error, else the last stderr line that is not a JSON statistics record, else the exit code."""
    lines = [line for line in res.stderr.splitlines() if line.strip() and not line.lstrip().startswith("{")]
    return f"{res.binary} failed: {res.error or (lines[-1] if lines else f'exit {res.returncode}')}"[:400]


def jsonl(text: str) -> list[dict]:
    """JSON objects, one per line. A line cut short by a stop is skipped."""
    out = []
    for line in text.splitlines():
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(row, dict):
            out.append(row)
    return out


ADAPTERS: dict[str, ScannerAdapter] = {}


def register(cls: type[ScannerAdapter]) -> type[ScannerAdapter]:
    if cls.timeout_key not in SCANNER_TIMEOUTS:
        raise ValueError(f"adapter {cls.__name__} has no timeout '{cls.timeout_key}' (rule B1)")
    if cls.name in ADAPTERS:
        raise ValueError(f"duplicate adapter {cls.name}")
    ADAPTERS[cls.name] = cls()
    return cls


def get(name: str) -> ScannerAdapter:
    return ADAPTERS[name]
