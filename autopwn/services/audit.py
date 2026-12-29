"""The audit trail: writing to it, reading it, and proving that nobody changed it."""
from __future__ import annotations

import json
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..db import audit
from ..db.paging import Page, page
from ..db.tables import AuditEvent
from .access import authorize
from .core import Actor, Core


def record(core: Core, s: Session, actor: Actor, action: str, lab_id: str | None = None, **data: Any) -> None:
    """Add an entry to the caller's unit of work. Call it last: it locks the chain until that work is stored."""
    audit.append(s, action, **actor.audit, lab_id=lab_id, data=data, at=core.clock())


def changes(before: dict[str, Any], after: dict[str, Any]) -> dict[str, Any]:
    """What changed, with the old and the new value (S6)."""
    return {"before": {k: v for k, v in before.items() if after.get(k) != v}, "after": {k: v for k, v in after.items() if before.get(k) != v}}


@dataclass(frozen=True)
class Verified:
    intact: bool
    broken_at: int | None
    entries: int


def listing(core: Core, actor: Actor, lab_id: str | None = None, *, action: str | None = None, who: str | None = None,
            limit: int = 50, after: str | None = None) -> Page[AuditEvent]:
    """Newest first. Without a lab: the whole server's trail, for administrators."""
    with core.db.session() as s:
        query = _visible(s, actor, lab_id)
        if action:
            query = query.where(AuditEvent.action == action)
        if who:
            query = query.where(AuditEvent.actor == who)
        return page(s, query, (AuditEvent.seq,), limit=limit, after=after)


def _visible(s: Session, actor: Actor, lab_id: str | None):
    if lab_id is None:
        from .permissions import require_permission

        require_permission(s, actor, "system.read")
        return select(AuditEvent)
    authorize(s, actor, "audit.read", lab_id)
    return select(AuditEvent).where(AuditEvent.lab_id == lab_id)


def verify(core: Core, actor: Actor) -> Verified:
    """Recompute the whole chain. Anyone who may read a trail may check it: the answer says nothing about other labs."""
    with core.db.session() as s:
        from .permissions import require_permission

        require_permission(s, actor, "audit.verify")
        broken = audit.first_broken(s)
        last = s.scalar(select(AuditEvent.seq).order_by(AuditEvent.seq.desc()).limit(1)) or 0
    return Verified(broken is None, broken, last)


def export(core: Core, actor: Actor, lab_id: str | None = None) -> Iterator[str]:
    """JSON lines, oldest first, with the hashes, so it can be checked elsewhere."""
    with core.db.session() as s:
        _visible(s, actor, lab_id)                  # refuse now, not when the first line is read

    def lines() -> Iterator[str]:
        with core.db.session() as s:
            for e in s.scalars(_visible(s, actor, lab_id).order_by(AuditEvent.seq).execution_options(yield_per=500)):
                yield json.dumps({c.key: getattr(e, c.key) for c in AuditEvent.__table__.columns}, ensure_ascii=False) + "\n"
    return lines()
