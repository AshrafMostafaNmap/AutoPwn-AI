"""The Celery application for the isolated browser queue worker (T12.1, T12.3).

    celery -A autopwn.browser.app worker -Q browser -c 2

Runs in the `browser-worker` container (`networks: [backend, agent_net]`, zero `lab`, zero `egress`),
keeping `autopwn.browser` decoupled from `autopwn.worker` per `.importlinter`.
"""
from __future__ import annotations

import atexit
import logging
import threading
from functools import cache

from celery.signals import worker_process_shutdown, worker_ready, worker_shutdown

from ..services import system
from ..services.core import Core
from ..services.queue import TOOL, celery_app
from ..settings import Settings
from . import consumer

log = logging.getLogger(__name__)
app = celery_app(Settings.from_env().redis_url)
_STOP_HEARTBEAT = threading.Event()


@cache
def core() -> Core:
    """Opened inside each browser-worker process, never before it forks."""
    return Core.open(Settings.from_env())


def shutdown_runtime() -> None:
    """Stop the heartbeat thread and close warm browser sessions cleanly."""
    _STOP_HEARTBEAT.set()
    consumer.shutdown_runtime()


def reset_runtime() -> None:
    """Reset module-level browser runtime state (tests and post-shutdown cleanup)."""
    _STOP_HEARTBEAT.clear()
    consumer.reset_runtime()


atexit.register(shutdown_runtime)


@worker_ready.connect
def _say_alive(**_: object) -> None:
    """Report browser-worker heartbeat in Redis for the System page."""
    _STOP_HEARTBEAT.clear()

    def tell() -> None:
        while not _STOP_HEARTBEAT.is_set():
            try:
                system.alive(core(), "browser")
            except Exception:
                log.warning("browser heartbeat failed", exc_info=True)
            _STOP_HEARTBEAT.wait(30)

    threading.Thread(target=tell, daemon=True).start()


@worker_shutdown.connect
@worker_process_shutdown.connect
def _on_shutdown(**_: object) -> None:
    shutdown_runtime()


@app.task(name=TOOL, bind=True, max_retries=None)
def browser_tool(self, run_id: str) -> str:
    return consumer.run_browser_tool(core(), run_id)
