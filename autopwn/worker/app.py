"""The Celery application of the workers.

    celery -A autopwn.worker.app worker -Q scans
"""
from __future__ import annotations

import threading
from functools import cache

from celery.signals import worker_process_init, worker_process_shutdown, worker_ready, worker_shutdown

from ..services import system
from ..services.core import Core
from ..services.queue import SCAN, TOOL, celery_app
from ..settings import Settings
from . import scans, tools

RETRY_AFTER = 15                        # seconds until a scan that could not start is tried again

app = celery_app(Settings.from_env().redis_url)
_STOP_HEARTBEAT = threading.Event()


@cache
def core() -> Core:
    """Opened inside each worker process, never before it forks."""
    return Core.open(Settings.from_env())


@worker_process_init.connect
def _on_process_init(**_: object) -> None:
    """Dispose any inherited SQLAlchemy pooled connections after prefork (psycopg safety)."""
    db = getattr(core(), "db", None)
    engine = getattr(db, "engine", None)
    if engine is not None:
        engine.dispose(close=False)


@worker_ready.connect
def _say_alive(**_: object) -> None:
    """Shown on the System page."""
    _STOP_HEARTBEAT.clear()

    def tell() -> None:
        while not _STOP_HEARTBEAT.is_set():
            system.alive(core(), "worker")
            _STOP_HEARTBEAT.wait(30)

    threading.Thread(target=tell, daemon=True).start()


@worker_shutdown.connect
@worker_process_shutdown.connect
def _on_shutdown(**_: object) -> None:
    _STOP_HEARTBEAT.set()


@app.task(name=SCAN, bind=True, max_retries=None)
def scan(self, scan_id: str) -> None:
    try:
        scans.run(core(), scan_id)
    except scans.Busy as e:
        raise self.retry(countdown=RETRY_AFTER, exc=e) from e


@app.task(name=TOOL, bind=True, max_retries=None)
def tool(self, run_id: str) -> str:
    return tools.run(core(), run_id)
