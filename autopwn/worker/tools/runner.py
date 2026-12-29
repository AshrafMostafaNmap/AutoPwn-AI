"""Shared runner, singleton Governor registry, Outcome, and ToolWatch for worker tools (T0.12)."""
from __future__ import annotations

import json
import logging
import re
import sys
import threading
import time
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import select

from ...adapters.governor import Governor
from ...db.findings import Origin, record_observations, upsert_service
from ...db.tables import ToolRun, User
from ...domain import Finding, Limits, Service, profile_named
from ...domain.redaction import Redactor
from ...domain.vault import Vault
from ...services import agent_plans, agent_sessions, events
from ...services.core import Actor, Core

log = logging.getLogger(__name__)
_GOVERNORS: dict[tuple[Any, ...], Governor] = {}
_GOVERNOR_LOCK = threading.Lock()
_URL_CREDS = re.compile(r"(https?://)([^:@/\s]+):([^@/\s]+)@")
CHECK_EVERY = 1.0


def _pkg() -> Any:
    return sys.modules[__package__] if __package__ in sys.modules else None


def _resolve_limits(core: Core) -> Limits:
    pkg = _pkg()
    fn = getattr(pkg, "_limits", _limits) if pkg is not None else _limits
    return fn(core)


def _limits_signature(limits: Limits) -> tuple[Any, ...]:
    return (limits.profile, tuple(sorted(limits.overrides)))


def get_governor(core: Core, *, limits: Limits | None = None) -> Governor:
    """Return a singleton Governor keyed by the exact Limits signature."""
    eff = limits if limits is not None else _resolve_limits(core)
    sig = _limits_signature(eff)
    with _GOVERNOR_LOCK:
        gov = _GOVERNORS.get(sig)
        if gov is None:
            gov = Governor(eff)
            _GOVERNORS[sig] = gov
        return gov


def reset_governor() -> None:
    """Tests only: clear cached Governors so a monkeypatched `_limits` takes effect."""
    with _GOVERNOR_LOCK:
        _GOVERNORS.clear()


class ToolWatch:
    """Asked repeatedly while a CLI adapter runs; checks the database at most once per second."""

    def __init__(self, core: Core, run_id: str | None):
        self.core, self.run_id, self._next, self._cancelled = core, run_id, 0.0, False

    def cancelled(self) -> bool:
        if not self.run_id:
            return False
        if not self._cancelled and time.monotonic() >= self._next:
            self._next = time.monotonic() + CHECK_EVERY
            with self.core.db.session() as s:
                status = s.scalar(select(ToolRun.status).where(ToolRun.id == self.run_id))
                self._cancelled = status is None or status == "cancelled"
        return self._cancelled


def _cancel_check(core: Core, origin: Origin):
    return ToolWatch(core, origin.tool_run_id).cancelled


def _scrub_urls(text: str) -> str:
    """Replace embedded URL credentials (`http://user:pass@host`) with `***` before logging/storing."""
    return _URL_CREDS.sub(r"\1\2:***@", text)


def _limits(core: Core) -> Limits:
    from ...domain.rate import parse_timeouts
    return Limits(profile_named("balanced"), tuple(parse_timeouts(core.settings.timeouts)[0].items()))


def _owner(core: Core, origin: Origin) -> Actor:
    with core.db.session() as s:
        user = s.get(User, origin.owner_id)
        return Actor(user.id, user.username, user.role, kind="agent")


def _load_vault(core: Core, session_id: str | None) -> Vault:
    if not session_id:
        return Vault()
    try:
        from ...services.vault_store import VaultStore
        return VaultStore.from_core(core).load(session_id)
    except Exception:
        log.warning("failed loading session vault %s; redaction falls back to patterns only", session_id, exc_info=True)
        return Vault()


def _save_session_vault_if_changed(core: Core, session_id: str | None, vault: Vault, before_version: int) -> None:
    if not session_id or vault.version <= before_version:
        return
    try:
        from ...services.vault_store import VaultStore
        VaultStore.from_core(core).save(session_id, vault)
    except Exception:
        log.warning("failed persisting updated session vault %s", session_id, exc_info=True)


@dataclass
class Outcome:
    summary: dict[str, Any]
    result_ref: str = ""
    findings: list[Finding] = field(default_factory=list)
    services: list[Service] = field(default_factory=list)
    extra_artifacts: list[str] = field(default_factory=list)


def _store(core: Core, origin: Origin, outcome: Outcome) -> None:
    if not outcome.services and not outcome.findings:
        return
    with core.db.session() as s:
        for service in outcome.services:
            upsert_service(s, origin, service)
        if outcome.findings:
            record_observations(s, origin, outcome.findings)


def _store_summary_artifact(core: Core, tool: str, outcome: Outcome, session_id: str | None = None) -> str:
    """Persist a compact redacted JSON summary of a completed tool run in the content-addressed store."""
    payload: dict[str, Any] = {"tool": tool, "summary": outcome.summary}
    if outcome.services:
        payload["services"] = [
            {"address": sv.address, "port": sv.port, "protocol": sv.protocol, "name": sv.name,
             "product": sv.product, "version": sv.version}
            for sv in outcome.services[:50]
        ]
    if outcome.findings:
        payload["findings"] = [
            {"title": f.title, "address": f.address, "port": f.port, "cvss": f.cvss, "category": f.category}
            for f in outcome.findings[:50]
        ]
    red = Redactor(_load_vault(core, session_id))
    encoded = red.scrub(json.dumps(payload, ensure_ascii=False, default=str)).encode("utf-8")
    return core.files.put(encoded)


def run(core: Core, run_id: str) -> str:
    """Execute a queued tool run. Returns its final status. Safe to deliver twice (R2)."""
    pkg = _pkg()
    handlers = pkg.HANDLERS
    store_fn = getattr(pkg, "_store", _store)
    with core.db.session() as s:
        row = s.scalars(select(ToolRun).where(ToolRun.id == run_id).with_for_update()).one_or_none()
        if row is None or row.status != "queued":
            return row.status if row else "missing"
        row.status, row.started_at = "running", core.clock()
        lab_id, owner_id, session_id, tool, task_ref = row.lab_id, row.owner_id, row.session_id, row.tool, row.task_ref
        args, ips = dict(row.args), list(row.args.get("_resolved") or [])
    events.publish(core, lab_id, "tool_run.updated", owner=owner_id, session=session_id, run=run_id, status="running")
    origin = Origin(lab_id, owner_id, "agent", tool_run_id=run_id, session_id=session_id)
    error = ""
    try:
        outcome = handlers[tool](core, origin, args, ips)
        store_fn(core, origin, outcome)
    except KeyError:
        outcome, error = Outcome({}), f"no handler for '{tool}'"
    except Exception as e:
        error = _scrub_urls(f"{type(e).__name__}: {e}")[:300]
        log.error("tool run %s (%s) failed: %s", run_id, tool, error)
        outcome = Outcome({})
    artifact_sha = _store_summary_artifact(core, tool, outcome, session_id) if not error else ""
    with core.db.session() as s:
        row = s.scalars(select(ToolRun).where(ToolRun.id == run_id).with_for_update()).one_or_none()
        if row is None:
            return "missing"
        final_status = "cancelled" if row.status == "cancelled" else ("failed" if error else "completed")
        row.status = final_status
        if final_status != "cancelled":
            row.error, row.result_ref, row.finished_at = error, outcome.result_ref, core.clock()
        elif row.finished_at is None:
            row.finished_at = core.clock()
        if final_status == "completed" and session_id and outcome.extra_artifacts:
            for extra_sha in outcome.extra_artifacts:
                agent_sessions.record_artifact(s, session_id, extra_sha)
        if artifact_sha and final_status == "completed":
            row.args = {**(row.args or {}), "_artifact": artifact_sha}
            if session_id:
                agent_sessions.record_artifact(s, session_id, artifact_sha)
        if final_status == "completed" and session_id and task_ref:
            agent_plans.record_result(s, session_id, task_ref, f"tool_run:{run_id}")
    events.publish(core, lab_id, "tool_run.updated", owner=owner_id, session=session_id, run=run_id,
                   status=final_status, summary=outcome.summary, error=error)
    if session_id:
        agent_sessions.resume_after_run(core, run_id)
    return final_status
