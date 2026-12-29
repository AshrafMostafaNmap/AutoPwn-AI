"""What happens by itself, once a minute.

    python -m autopwn.worker.beat

A plain loop, not a queue: a minute's work is a few queries, and a queue full of long scans must
not delay it.
"""
from __future__ import annotations

import logging
import signal
import threading
from collections.abc import Callable

from sqlalchemy import delete, select

from ..db.tables import EventRow, ScanRow, ToolRun
from ..domain import RunStatus
from ..services import approvals, events, findings, schedules, system
from ..services.agent_sessions import resume_after_run, resume_stranded
from ..services.core import Core
from ..services.queue import SCAN, TOOL
from ..settings import Settings
from .scans import lock_key

log = logging.getLogger(__name__)
EVERY = 60.0
LOST_AFTER = 300.0                      # a scan this old that nobody is working on was lost with its worker
STALE_TOOL_AFTER = 1800.0               # a tool run stuck in "running" longer than 30 min lost its worker
ORPHAN_QUEUED_REQUEUE_AFTER = 120.0     # requeue an orphaned queued tool run once after 2 min
ORPHAN_QUEUED_FAIL_AFTER = 600.0        # fail a queued tool run still unstarted after 10 min
KEEP_EVENTS = 7 * 86400.0


def restart_lost(core: Core) -> int:
    """Put scans back in the queue whose worker died. Redis would only do it after hours. Twice is harmless (R2)."""
    if core.redis is None:
        return 0
    with core.db.session() as s:
        waiting = s.execute(select(ScanRow.id, ScanRow.status, ScanRow.started_at, ScanRow.created_at).where(
            ScanRow.status.in_((RunStatus.RUNNING.value, RunStatus.QUEUED.value)))).all()
    lost = 0
    for scan_id, status, started, created in waiting:
        since = started if status == RunStatus.RUNNING.value else created
        if core.clock() - (since or 0) < LOST_AFTER or core.redis.exists(lock_key(scan_id)):
            continue
        if core.redis.set(f"autopwn:requeued:{scan_id}", "1", nx=True, ex=int(LOST_AFTER)):
            core.queue.send(SCAN, scan_id, queue="scans")
            lost += 1
    return lost


def recover_stale_tool_runs(core: Core) -> int:
    """Fail tool runs stuck in `running` past STALE_TOOL_AFTER and wake any waiting agent session."""
    now = core.clock()
    cutoff = now - STALE_TOOL_AFTER
    stale: list[tuple[str, str, str, str | None]] = []
    with core.db.session() as s:
        rows = s.scalars(select(ToolRun).where(ToolRun.status == "running").with_for_update(skip_locked=True)).all()
        for row in rows:
            since = row.started_at if row.started_at is not None else row.created_at
            if since is None or since >= cutoff:
                continue
            row.status = "failed"
            row.error = "timed out (stale worker)"
            row.finished_at = now
            stale.append((row.id, row.lab_id, row.owner_id, row.session_id))
    for run_id, lab_id, owner_id, session_id in stale:
        events.publish(core, lab_id, "tool_run.updated", owner=owner_id, session=session_id,
                       run=run_id, status="failed", error="timed out (stale worker)")
        if session_id:
            resume_after_run(core, run_id)
    return len(stale)


def recover_orphaned_queued_tool_runs(core: Core) -> int:
    """Requeue once orphaned `queued` ToolRuns at 120s and fail them at 600s (skip_locked on PG)."""
    now = core.clock()
    requeue_candidates: list[tuple[str, str]] = []
    failed: list[tuple[str, str, str, str | None]] = []
    with core.db.session() as s:
        rows = s.scalars(select(ToolRun).where(ToolRun.status == "queued").with_for_update(skip_locked=True)).all()
        for row in rows:
            age = now - (row.created_at if row.created_at is not None else now)
            if age >= ORPHAN_QUEUED_FAIL_AFTER:
                row.status = "failed"
                row.error = "timed out in queue (lost worker)"
                row.finished_at = now
                failed.append((row.id, row.lab_id, row.owner_id, row.session_id))
            elif age >= ORPHAN_QUEUED_REQUEUE_AFTER:
                requeue_candidates.append((row.id, row.queue or "tools"))
    recovered = 0
    if core.redis is not None:
        for run_id, queue_name in requeue_candidates:
            if core.redis.set(f"autopwn:requeued:tool:{run_id}", "1", nx=True, ex=int(ORPHAN_QUEUED_FAIL_AFTER)):
                core.queue.send(TOOL, run_id, queue=queue_name)
                recovered += 1
    for run_id, lab_id, owner_id, session_id in failed:
        events.publish(core, lab_id, "tool_run.updated", owner=owner_id, session=session_id,
                       run=run_id, status="failed", error="timed out in queue (lost worker)")
        if session_id:
            resume_after_run(core, run_id)
        recovered += 1
    return recovered


def forget_old_events(core: Core) -> int:
    """They only serve pages that reconnect. The audit trail is what is kept."""
    with core.db.session() as s:
        return s.execute(delete(EventRow).where(EventRow.created_at < core.clock() - KEEP_EVENTS)).rowcount


JOBS: tuple[Callable[[Core], int], ...] = (
    schedules.run_due, findings.expire_accepted, approvals.expire,
    restart_lost, recover_stale_tool_runs, recover_orphaned_queued_tool_runs,
    resume_stranded, forget_old_events,
)


def tick(core: Core) -> dict[str, int]:
    """One minute. A job that fails does not stop the others."""
    done = {}
    for job in JOBS:
        try:
            done[job.__name__] = job(core)
        except Exception:
            log.exception("%s failed", job.__name__)
    system.alive(core, "beat")
    return done


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    core, stop = Core.open(Settings.from_env()), threading.Event()
    for name in (signal.SIGTERM, signal.SIGINT):
        signal.signal(name, lambda *_: stop.set())
    while not stop.is_set():
        if busy := {name: n for name, n in tick(core).items() if n}:
            log.info("done: %s", busy)
        stop.wait(EVERY)


if __name__ == "__main__":
    main()
