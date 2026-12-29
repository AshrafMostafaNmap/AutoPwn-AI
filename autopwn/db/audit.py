"""The audit trail: every entry's hash covers the one before it, so a changed or removed entry shows.

`append` joins the caller's unit of work: the action and its entry are stored together or not at
all. It locks the chain until that work commits, so call it last.
"""
from __future__ import annotations

import json
import time
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..domain import sha256_text
from .tables import AuditEvent, AuditHead
from .values import storable

GENESIS = "0" * 64
ACTOR_TYPES = ("user", "system", "agent")


def _digest(e: AuditEvent) -> str:
    body = {"seq": e.seq, "ts": e.ts, "actor": e.actor, "actor_type": e.actor_type, "lab_id": e.lab_id,
            "session_id": e.session_id, "ip": e.ip, "action": e.action, "data": e.data}
    return sha256_text(e.prev + json.dumps(body, sort_keys=True, ensure_ascii=False))


def _head(s: Session) -> AuditHead:
    lock = select(AuditHead).with_for_update()
    head = s.scalar(lock)
    if head is None:                    # the first entry ever
        from sqlalchemy.dialects import postgresql, sqlite
        insert = (postgresql if s.get_bind().dialect.name == "postgresql" else sqlite).insert
        s.execute(insert(AuditHead).values(id=1, seq=0, hash=GENESIS).on_conflict_do_nothing())
        head = s.scalars(lock).one()
    return head


def append(s: Session, action: str, *, actor: str, actor_type: str = "user", lab_id: str | None = None,
           session_id: str | None = None, ip: str = "", data: dict[str, Any] | None = None, at: float | None = None) -> AuditEvent:
    if actor_type not in ACTOR_TYPES:
        raise ValueError(f"actor_type must be one of {', '.join(ACTOR_TYPES)}")
    head = _head(s)
    event = AuditEvent(seq=head.seq + 1, ts=round(time.time() if at is None else at, 3), actor=storable(actor)[:64],
                       actor_type=actor_type, lab_id=lab_id, session_id=session_id, ip=ip, action=action,
                       data=json.loads(json.dumps(storable(data or {}))), prev=head.hash)
    event.hash = _digest(event)
    head.seq, head.hash = event.seq, event.hash
    s.add(event)
    s.flush()
    return event


def first_broken(s: Session) -> int | None:
    """The first entry that was changed, or whose predecessor is missing. None when the chain is intact."""
    seq, prev = 0, GENESIS
    for e in s.scalars(select(AuditEvent).order_by(AuditEvent.seq).execution_options(yield_per=1000)):
        if e.seq != seq + 1 or e.prev != prev or e.hash != _digest(e):
            return seq + 1
        seq, prev = e.seq, e.hash
    head = s.get(AuditHead, 1)          # shows entries cut off at the end
    expected = (head.seq, head.hash) if head else (0, GENESIS)
    return None if expected == (seq, prev) else seq + 1
