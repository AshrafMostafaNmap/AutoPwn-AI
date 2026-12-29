"""A user's own sign-ins."""
from __future__ import annotations

from sqlalchemy import select

from ..db.tables import LoginSession, User
from . import audit
from .auth import end_sessions
from .core import Actor, Core
from .errors import NotFound


def listing(core: Core, actor: Actor) -> list[LoginSession]:
    """The ones still alive, latest first."""
    now, settings = core.clock(), core.settings
    with core.db.session() as s:
        return list(s.scalars(select(LoginSession).where(
            LoginSession.user_id == actor.id, LoginSession.revoked_at.is_(None), LoginSession.created_at > now - settings.refresh_ttl,
            LoginSession.last_seen_at > now - settings.idle_timeout).order_by(LoginSession.last_seen_at.desc())))


def end(core: Core, actor: Actor, session_id: str) -> None:
    with core.db.session() as s:
        if not end_sessions(s, core.clock(), LoginSession.id == session_id, LoginSession.user_id == actor.id):
            raise NotFound("no such session")
        audit.record(core, s, actor, "session.ended", ended=session_id)


def alive(core: Core, actor: Actor) -> bool:
    """For a live connection, which outlives its access token: is the user still signed in?"""
    now, settings = core.clock(), core.settings
    with core.db.session() as s:
        return s.scalar(select(LoginSession.id).join(User).where(
            LoginSession.id == actor.session_id, LoginSession.revoked_at.is_(None), User.active,
            LoginSession.created_at > now - settings.refresh_ttl, LoginSession.last_seen_at > now - settings.idle_timeout)) is not None
