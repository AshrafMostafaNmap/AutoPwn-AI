"""Is the server well? (G39)"""
from __future__ import annotations

import shutil
import time
from dataclasses import dataclass

from sqlalchemy import func, select, text

from .. import __version__
from ..db.tables import EvidenceRow, ScanRow
from ..domain import RunStatus
from . import permissions
from .core import Actor, Core

BEAT_KEY = "autopwn:alive"              # a hash: service name -> when it was last alive
SERVICES = ("worker", "beat", "agent", "proxy", "browser", "mcp")


def alive(core: Core, name: str) -> None:
    """A service says that it is running."""
    if core.redis is not None:
        core.redis.hset(BEAT_KEY, name, str(time.time()))


def health(core: Core) -> dict[str, bool]:
    def works(check) -> bool:
        try:
            check()
            return True
        except Exception:
            return False

    def database() -> None:
        with core.db.session() as s:
            s.execute(text("SELECT 1"))
    return {"database": works(database), "queue": core.redis is not None and works(core.redis.ping)}


@dataclass(frozen=True)
class Stats:
    version: str
    database: bool
    queue: bool
    scans_running: int
    scans_waiting: int
    evidence_bytes: int
    database_bytes: int
    disk_free_bytes: int
    services: dict[str, float]


def stats(core: Core, actor: Actor) -> Stats:
    with core.db.session() as s:
        permissions.require_permission(s, actor, "system.read")
        counts = dict(s.execute(select(ScanRow.status, func.count()).group_by(ScanRow.status)).all())
        postgres = core.db.engine.dialect.name == "postgresql"
        size = s.scalar(text("SELECT pg_database_size(current_database())")) if postgres else 0
        evidence = int(s.scalar(select(func.coalesce(func.sum(EvidenceRow.size), 0))) or 0)
    try:
        seen = core.redis.hgetall(BEAT_KEY) if core.redis is not None else {}
    except Exception:
        seen = {}
    return Stats(__version__, **health(core), scans_running=counts.get(RunStatus.RUNNING.value, 0),
                 scans_waiting=counts.get(RunStatus.QUEUED.value, 0) + counts.get(RunStatus.AWAITING_APPROVAL.value, 0),
                 evidence_bytes=evidence, database_bytes=size, disk_free_bytes=shutil.disk_usage(core.settings.data_dir).free,
                 services={name: round(time.time() - float(seen[name]), 1) for name in SERVICES if name in seen})
