"""Run one queued scan (R2): safe to deliver twice, and to continue after a worker died."""
from __future__ import annotations

import logging
import threading
import time
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from functools import partial

from sqlalchemy import select

from ..db.findings import Origin
from ..db.sink import DbSink, load_scan
from ..db.tables import AssetRow, ScanRow, ServiceRow, User
from ..domain import Criticality, Exposure, Limits, RunStatus, Scan, TimeWindow, from_dict, profile_named
from ..domain.rate import parse_timeouts
from ..domain.vault import Vault
from ..pipeline import Stage, StageContext, build_stages, run_scan
from ..services import alerts, approvals, events
from ..services import proxy as proxy_svc
from ..services.access import access_to
from ..services.core import Actor, Core
from ..vulndb import CveMatcher, VulnDB
from .tools.runner import get_governor

log = logging.getLogger(__name__)
LOCK_SECONDS = 60
CHECK_EVERY = 1.0
MAX_KNOWN_PORTS = 500


class Busy(Exception):
    """Not now: try the task again in a while."""


def lock_key(scan_id: str) -> str:
    return f"autopwn:scan:{scan_id}"


def stages(core: Core) -> dict[str, Stage]:
    return build_stages(CveMatcher(VulnDB(core.settings.vulndb)))


def run(core: Core, scan_id: str) -> str:
    """Returns the scan's status. Raises Busy when another worker has it, or its owner has a scan running."""
    with _only_worker(core, scan_id):
        if not _claim(core, scan_id):
            with core.db.session() as s:
                row = s.get(ScanRow, scan_id)
                return row.status if row else "missing"
        return _run(core, scan_id)


_RENEW_LOCK_LUA = (
    "if redis.call('get', KEYS[1]) == ARGV[1] then return redis.call('expire', KEYS[1], ARGV[2]) else return 0 end"
)
_RELEASE_LOCK_LUA = (
    "if redis.call('get', KEYS[1]) == ARGV[1] then return redis.call('del', KEYS[1]) else return 0 end"
)


@contextmanager
def _only_worker(core: Core, scan_id: str) -> Iterator[None]:
    """A lock that its holder keeps renewing, so a worker that died loses it within a minute."""
    if core.redis is None:
        yield
        return
    key, token, done = lock_key(scan_id), uuid.uuid4().hex, threading.Event()
    if not core.redis.set(key, token, nx=True, ex=LOCK_SECONDS):
        raise Busy("another worker has this scan")

    def renew() -> None:
        while not done.wait(LOCK_SECONDS / 4):
            try:
                core.redis.eval(_RENEW_LOCK_LUA, 1, key, token, LOCK_SECONDS)
            except Exception:                       # the next try may work
                log.warning("the lock of scan %s was not renewed", scan_id)
    threading.Thread(target=renew, daemon=True).start()
    try:
        yield
    finally:
        done.set()
        try:
            core.redis.eval(_RELEASE_LOCK_LUA, 1, key, token)
        except Exception:
            try:
                cur = core.redis.get(key)
                if cur in (token, token.encode()):
                    core.redis.delete(key)
            except Exception:
                log.warning("the lock of scan %s was not released", scan_id)


def _claim(core: Core, scan_id: str) -> bool:
    """Mark the scan as running. False when there is nothing left to do."""
    with core.db.session() as s:
        scan = s.scalar(select(ScanRow).where(ScanRow.id == scan_id).with_for_update())
        if scan is None or RunStatus(scan.status).finished:
            return False
        if scan.cancel_requested:
            scan.status, scan.finished_at = RunStatus.CANCELLED.value, core.clock()
            return False
        student = s.scalar(select(User.role).where(User.id == scan.requested_by)) == "student"
        if student and s.scalar(select(ScanRow.id).where(ScanRow.requested_by == scan.requested_by, ScanRow.id != scan_id,
                                                         ScanRow.status == RunStatus.RUNNING.value).limit(1)):
            raise Busy("the student's other scan is still running")
        scan.status, scan.started_at = RunStatus.RUNNING.value, scan.started_at or core.clock()
        return True


def _run(core: Core, scan_id: str) -> str:
    error, sink = "", None
    try:
        ctx = _context(core, scan_id)
        sink = ctx.sink
        ctx.emit("scan.started")
        scan = run_scan(ctx, stages(core))
        status = scan.status
        if status in (RunStatus.COMPLETED, RunStatus.PARTIAL):
            sink.close(scan)
        error = next((r.error for r in scan.stages if r.status is RunStatus.FAILED), "")
    except Exception as e:
        log.exception("scan %s stopped", scan_id)
        status, error = RunStatus.FAILED, f"{type(e).__name__}: {e}"[:500]
    with core.db.session() as s:
        row = s.scalars(select(ScanRow).where(ScanRow.id == scan_id).with_for_update()).one()
        if row.cancel_requested:
            status = RunStatus.CANCELLED
        row.status, row.error = status.value, error
        row.finished_at = core.clock() if status.finished else None
        lab_id, owner_id = row.lab_id, row.requested_by
    alerts.after_scan(core, scan_id, sink.recorded if sink else [], status, error)
    events.publish(core, lab_id, "scan.finished" if status.finished else "scan.waiting", scan=scan_id, owner=owner_id,
                   status=status.value, error=error)
    return status.value


def _context(core: Core, scan_id: str) -> StageContext:
    """Everything a scan may do is read again here: the lab or the user may have changed since it was requested."""
    with core.db.session() as s:
        scan, row = load_scan(s, scan_id), s.get(ScanRow, scan_id)
        user = s.get(User, row.requested_by)
        if user is None or not user.active:
            raise PermissionError("the account that asked for this scan is not active")
        actor = Actor(user.id, user.username, user.role)
        access = access_to(s, actor, row.lab_id)
        from ..services import permissions

        eff = permissions.effective_permissions(s, actor, access.lab, now=core.clock())
        if not eff.active or not eff.allows("scans.start"):
            raise PermissionError("the account that asked for this scan is no longer allowed to run scans")
        lab = access.lab
        if lab.locked or not lab.authorization:
            raise PermissionError("the lab is locked or has no authorization")
        criticality = {a.address: Criticality(a.criticality) for a in s.scalars(
            select(AssetRow).where(AssetRow.lab_id == lab.id, AssetRow.criticality.is_not(None)))}
        ports = s.scalars(select(ServiceRow.port).join(AssetRow).where(AssetRow.lab_id == lab.id, ServiceRow.protocol == "tcp")
                          .distinct().limit(MAX_KNOWN_PORTS)).all()
    allowed = access.techniques()
    scan.techniques = [t for t in scan.techniques if t in allowed]
    limits = Limits(profile_named(scan.rate_profile), tuple(parse_timeouts(core.settings.timeouts)[0].items()))
    proxy_url, proxy_vault = "", None
    if core.settings.proxy_url:
        proxy_vault = Vault()
        raw_proxy = proxy_svc.proxy_url_for(core.settings.proxy_url, core.settings.signing_secret(), scan_id)
        proxy_url = proxy_vault.tokenize(raw_proxy, kind="proxy")
    return StageContext(
        scan, access.scope, core.files, DbSink(core.db, Origin(lab.id, user.id, "pipeline", scan_id=scan_id)), access.roe,
        from_dict(TimeWindow, lab.window) if lab.window else None, criticality, Exposure(lab.exposure) if lab.exposure else None, list(ports),
        get_governor(core, limits=limits), approve=lambda finding, check: approvals.ask_for_check(core, scan_id, finding.fingerprint, check, finding.address),
        approve_every_check=bool(access.permissions and access.permissions.validation == "approval"),
        cancelled=Watch(core, scan).cancelled, emit=partial(_emit, core, scan, user.id), clock=core.clock,
        proxy_url=proxy_url, proxy_vault=proxy_vault)


def _emit(core: Core, scan: Scan, owner_id: str, kind: str, **data) -> None:
    events.publish(core, scan.lab_id, kind, scan=scan.id, owner=owner_id, **data)


class Watch:
    """Asked many times a second while a scanner runs; looks at the database once a second."""

    def __init__(self, core: Core, scan: Scan):
        self.core, self.scan, self._next, self._cancelled = core, scan, 0.0, False

    def cancelled(self) -> bool:
        if not self._cancelled and time.monotonic() >= self._next:
            self._next = time.monotonic() + CHECK_EVERY
            with self.core.db.session() as s:
                self._cancelled = bool(s.scalar(select(ScanRow.cancel_requested).where(ScanRow.id == self.scan.id)))
        return self._cancelled
