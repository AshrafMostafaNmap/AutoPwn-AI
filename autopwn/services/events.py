"""Live events for the dashboard: sent through Redis, and kept so a page that reconnects can catch up.

An event may name its `owner`: then only that user hears it, and the staff when it is about a
scan. What an agent session says is for its owner alone.
"""
from __future__ import annotations

import asyncio
import json
import logging
import threading
import weakref
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import Any

from sqlalchemy import select

from ..db.tables import EventRow
from ..db.values import storable
from .access import authorize
from .core import Actor, Core

log = logging.getLogger(__name__)
CHANNEL = "autopwn:events"
PRIVATE = frozenset({"plan.proposed", "plan.approved", "mode.changed", "task.updated", "tool_run.updated",
                     "session.updated", "session.compacted", "message.delta", "question.asked"})   # agent events: the owner only (03 §5)
MAX_MISSED = 500
MAX_WAITING = 1000
_LOCAL_HUBS_LOCK = threading.Lock()
_LOCAL_HUBS: weakref.WeakSet[Hub] = weakref.WeakSet()


def publish(core: Core, lab_id: str, kind: str, **data: Any) -> None:
    """Never fails the work it reports on."""
    try:
        with core.db.session() as s:
            row = EventRow(lab_id=lab_id, kind=kind, data=storable(data), created_at=core.clock())
            s.add(row)
            s.flush()
            message = _message(row)
        if core.redis is not None:
            core.redis.publish(CHANNEL, json.dumps(message))
        else:
            with _LOCAL_HUBS_LOCK:
                hubs = list(_LOCAL_HUBS)
            for hub in hubs:
                if hub.core is core:
                    hub._tell(message)
    except Exception:
        log.exception("event %s was not published", kind)


def _message(row: EventRow) -> dict[str, Any]:
    return {"id": row.id, "lab_id": row.lab_id, "kind": row.kind, "at": row.created_at, "data": row.data}


@dataclass(frozen=True)
class Audience:
    """One user listening to one lab."""
    lab_id: str
    user_id: str
    staff: bool

    def hears(self, message: dict[str, Any]) -> bool:
        if message["lab_id"] != self.lab_id:
            return False
        owner = message["data"].get("owner")
        if owner == self.user_id:
            return True
        return self.staff and message["kind"] not in PRIVATE


def audience(core: Core, actor: Actor, lab_id: str) -> Audience:
    with core.db.session() as s:
        return Audience(lab_id, actor.id, not authorize(s, actor, "results.read", lab_id).is_student)


def missed_since(core: Core, who: Audience, since: int) -> tuple[list[dict[str, Any]], bool]:
    """Return missed events after `since` and whether the backlog exceeded MAX_MISSED (requires resync)."""
    with core.db.session() as s:
        rows = list(s.scalars(
            select(EventRow).where(EventRow.lab_id == who.lab_id, EventRow.id > since)
            .order_by(EventRow.id).limit(MAX_MISSED + 1)
        ))
        truncated = len(rows) > MAX_MISSED
        rows = rows[:MAX_MISSED]
        return [m for m in map(_message, rows) if who.hears(m)], truncated


def missed(core: Core, who: Audience, since: int) -> list[dict[str, Any]]:
    items, _ = missed_since(core, who, since)
    return items


class Hub:
    """This process's one connection to the channel, shared by every page it serves."""

    def __init__(self, core: Core):
        self.core = core
        self._pages: set[tuple[asyncio.AbstractEventLoop, asyncio.Queue]] = set()
        self._lock = threading.Lock()
        self._ready, self._stop = threading.Event(), threading.Event()
        self._thread: threading.Thread | None = None
        with _LOCAL_HUBS_LOCK:
            _LOCAL_HUBS.add(self)

    @asynccontextmanager
    async def listen(self) -> AsyncIterator[asyncio.Queue]:
        """A queue of every event from now on."""
        page = (asyncio.get_running_loop(), asyncio.Queue(MAX_WAITING))
        with self._lock:
            self._pages.add(page)
            if self._thread is None and self.core.redis is not None:
                self._thread = threading.Thread(target=self._read, daemon=True)
                self._thread.start()
        try:
            if self._thread is not None:
                await asyncio.to_thread(self._ready.wait, 5.0)
            yield page[1]
        finally:
            with self._lock:
                self._pages.discard(page)

    def close(self) -> None:
        self._stop.set()

    def _read(self) -> None:
        while not self._stop.is_set():
            try:
                with self.core.redis.pubsub(ignore_subscribe_messages=True) as channel:
                    channel.subscribe(CHANNEL)
                    channel.get_message(timeout=1.0)
                    if self._ready.is_set():            # it was lost: the pages may have missed something
                        self._tell({"kind": "resync"})
                    self._ready.set()
                    while not self._stop.is_set():
                        if message := channel.get_message(timeout=1.0):
                            self._tell(json.loads(message["data"]))
            except Exception:
                log.warning("the event channel was lost, trying again")
                self._stop.wait(2.0)

    def _tell(self, message: dict[str, Any]) -> None:
        with self._lock:
            pages = list(self._pages)
        for loop, queue in pages:
            try:
                loop.call_soon_threadsafe(_offer, queue, message)
            except RuntimeError:                        # its loop has ended
                pass


def _offer(queue: asyncio.Queue, message: dict[str, Any]) -> None:
    """A page too slow to read is told to load everything again, once it does."""
    if queue.full():
        while not queue.empty():
            queue.get_nowait()
        message = {"kind": "resync"}
    queue.put_nowait(message)
