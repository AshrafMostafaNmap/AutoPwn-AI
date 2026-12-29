"""The task queue as the services see it: names and queues, never the code that runs there."""
from __future__ import annotations

from functools import cached_property
from typing import Any

SCAN = "autopwn.scan"                   # the name is part of the messages in Redis: never change it
TOOL = "autopwn.tool"
AGENT_TURN = "autopwn.agent_turn"       # one turn of an agent session
AI_JOB = "autopwn.ai_job"               # a single explain/summary call
LLM_TEST = "autopwn.llm_test"           # a provider connection test
LLM_DISCOVER = "autopwn.llm_discover"   # live provider model list discovery

# A task is acknowledged when it ends, so a worker that dies hands it back. Redis delivers it again
# after this many seconds; a full scan takes longer than the default hour.
VISIBILITY_TIMEOUT = 12 * 3600


def connect(url: str):
    if not url:
        return None
    import redis
    return redis.Redis.from_url(url, decode_responses=True, socket_timeout=5, socket_connect_timeout=5, health_check_interval=30)


def celery_app(redis_url: str):
    """The application shared by the services (to send), the workers and beat (to run)."""
    from celery import Celery
    if not redis_url:
        raise RuntimeError("AUTOPWN_REDIS_URL is not set")
    app = Celery("autopwn", broker=redis_url)
    app.conf.update(task_serializer="json", accept_content=["json"], task_ignore_result=True, task_acks_late=True,
                    task_reject_on_worker_lost=True, worker_prefetch_multiplier=1, worker_concurrency=2,
                    worker_max_tasks_per_child=50,
                    broker_connection_retry_on_startup=True, worker_hijack_root_logger=False,
                    broker_transport_options={"visibility_timeout": VISIBILITY_TIMEOUT, "socket_timeout": 10,
                                              "socket_connect_timeout": 5})
    return app


class CeleryQueue:
    def __init__(self, redis_url: str):
        self.redis_url = redis_url

    @cached_property
    def _app(self):
        return celery_app(self.redis_url)

    def send(self, task: str, *args: Any, queue: str) -> None:
        self._app.send_task(task, args=args, queue=queue, retry=False)
