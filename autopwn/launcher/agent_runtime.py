"""Composition root for the `agent` container: runs Celery agent worker + TLS MCP server (T13.1).

Lives in `autopwn.launcher` (the top layer in `.importlinter`) so `agent` and `mcp` remain
independent sibling packages while sharing one container and failing fast together if either exits.
"""
from __future__ import annotations

import logging
import os
import signal
import subprocess
import sys
import threading
import time

from .. import tls
from ..mcp import create_mcp_app
from ..services import system
from ..services.core import Core
from ..settings import Settings

log = logging.getLogger(__name__)


def _start_heartbeat(core: Core) -> threading.Event:
    stop = threading.Event()

    def tell() -> None:
        while not stop.is_set():
            try:
                system.alive(core, "mcp")
            except Exception:
                log.warning("mcp heartbeat failed", exc_info=True)
            stop.wait(30)

    threading.Thread(target=tell, daemon=True).start()
    return stop


def serve_mcp(settings: Settings | None = None) -> int:
    """Serve the PAT-authenticated MCP Streamable HTTP endpoint over TLS on `settings.mcp_port`."""
    import uvicorn

    cfg = settings or Settings.from_env()
    cert, key = tls.ensure_cert(cfg)
    core = Core.open(cfg)
    stop = _start_heartbeat(core)
    try:
        uvicorn.run(
            create_mcp_app(core),
            host=cfg.host,
            port=cfg.mcp_port,
            ssl_certfile=cert,
            ssl_keyfile=key,
            log_level="info",
            proxy_headers=False,
        )
    finally:
        stop.set()
    return 0


def _terminate_all(procs: list[subprocess.Popen]) -> None:
    for proc in procs:
        if proc.poll() is None:
            try:
                proc.terminate()
            except OSError:
                pass
    for proc in procs:
        if proc.poll() is None:
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                try:
                    proc.kill()
                except OSError:
                    pass


def run_agent_and_mcp(settings: Settings | None = None) -> int:
    """Supervise the Celery `agent` worker and the MCP server together; exit if either dies."""
    cfg = settings or Settings.from_env()
    celery_cmd = ["celery", "-A", "autopwn.agent.app", "worker", "-Q", "agent", "-n", "agent@%h"]
    if not cfg.mcp_enabled:
        os.execvp("celery", celery_cmd)
        return 0

    mcp_cmd = [sys.executable, "-m", "autopwn.cli", "mcp"]
    stop_requested = False

    def _handle_signal(_signum: int, _frame: object) -> None:
        nonlocal stop_requested
        stop_requested = True

    old_term = signal.signal(signal.SIGTERM, _handle_signal)
    old_int = signal.signal(signal.SIGINT, _handle_signal)
    children: list[tuple[str, subprocess.Popen]] = []
    try:
        children.append(("celery", subprocess.Popen(celery_cmd)))
        children.append(("mcp", subprocess.Popen(mcp_cmd)))
        while not stop_requested:
            for name, proc in children:
                rc = proc.poll()
                if rc is not None:
                    log.warning("supervised child '%s' exited with code %s; shutting down sibling", name, rc)
                    return rc if rc != 0 else 1
            time.sleep(0.5)
        return 0
    finally:
        signal.signal(signal.SIGTERM, old_term)
        signal.signal(signal.SIGINT, old_int)
        _terminate_all([proc for _, proc in children])
