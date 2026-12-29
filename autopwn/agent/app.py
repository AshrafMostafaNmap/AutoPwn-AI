"""The agent container's Celery app: it consumes the `agent` queue, one turn per task.

    celery -A autopwn.agent.app worker -Q agent

Separate from the worker (which runs scanners on `scans`/`tools`), so a chat turn never waits
behind a full scan, and the agent is the only process that talks to model providers.
"""
from __future__ import annotations

import threading
from functools import cache

from celery.signals import worker_ready

from ..services import system
from ..services.core import Core
from ..services.queue import AGENT_TURN, AI_JOB, LLM_DISCOVER, LLM_TEST, celery_app
from ..settings import Settings
from . import runner

app = celery_app(Settings.from_env().redis_url)


@cache
def core() -> Core:
    return Core.open(Settings.from_env())


@worker_ready.connect
def _say_alive(**_: object) -> None:
    """Shown on the System page."""
    def tell() -> None:
        while True:
            system.alive(core(), "agent")
            pause.wait(30)
    pause = threading.Event()
    threading.Thread(target=tell, daemon=True).start()


@app.task(name=AGENT_TURN, bind=True, max_retries=None)
def agent_turn(self, session_id: str) -> str:
    return runner.run_turn(core(), session_id)


@app.task(name=AI_JOB, bind=True, max_retries=None)
def ai_job(self, kind: str, subject_id: str, requester_id: str | None = None) -> str:
    from ..services import ai
    ai.run(core(), kind, subject_id, requester_id=requester_id)
    return "done"


@app.task(name=LLM_TEST, bind=True, max_retries=None)
def llm_test(self, model_id: str) -> str:
    from ..services.llm_gateway import LlmGateway
    LlmGateway(core()).run_test(model_id)
    return "done"


@app.task(name=LLM_DISCOVER, bind=True, max_retries=None)
def llm_discover(self, provider_id: str) -> str:
    from ..services.llm_gateway import LlmGateway
    LlmGateway(core()).run_discover(provider_id)
    return "done"
