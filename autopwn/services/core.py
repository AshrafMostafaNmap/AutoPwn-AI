"""What every service works with."""
from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from typing import Any, Protocol

from ..db import Database
from ..db.files import FileStore
from ..settings import Settings


class Queue(Protocol):
    def send(self, task: str, *args: Any, queue: str) -> None: ...


@dataclass(frozen=True)
class Core:
    db: Database
    settings: Settings
    files: FileStore
    queue: Queue
    redis: Any = None                                   # redis.Redis, None in some tests
    clock: Callable[[], float] = time.time

    @classmethod
    def open(cls, settings: Settings, queue: Queue | None = None) -> Core:
        from .queue import CeleryQueue, connect
        redis = connect(settings.redis_url)
        return cls(Database.open(settings.database), settings, FileStore(settings.evidence_dir_path),
                   queue or CeleryQueue(settings.redis_url), redis)


@dataclass(frozen=True)
class Actor:
    """Who is asking. The agent acts as its user: same rights, marked in the audit trail."""
    id: str
    username: str
    role: str
    display_name: str = ""
    must_change: bool = False
    session_id: str | None = None                       # the login session
    ip: str = ""
    kind: str = field(default="user")                   # user | agent | system

    def as_agent(self) -> Actor:
        return replace(self, kind="agent")

    @property
    def audit(self) -> dict[str, Any]:
        return {"actor": self.username, "actor_type": self.kind, "session_id": self.session_id, "ip": self.ip}
