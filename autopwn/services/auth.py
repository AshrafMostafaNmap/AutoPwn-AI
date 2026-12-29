"""Signing in and staying signed in (docs/architecture/03-api-and-roles.md sections 5 and 6).

A short access token names the session; a refresh token, stored only as a hash, changes every time
it is used, and an old one coming back ends the session. Wrong passwords lock the username,
whatever address they come from (A6).
"""
from __future__ import annotations

import secrets
import threading
from dataclasses import dataclass

import jwt
from sqlalchemy import select, update
from sqlalchemy.dialects import postgresql, sqlite
from sqlalchemy.orm import Session

from ..db.tables import Lockout, LoginSession, User, new_id
from . import audit
from .core import Actor, Core
from .errors import Invalid, NotSignedIn, TooMany
from .security import hash_password, needs_rehash, password_problem, token, token_hash, verify_password

ALGORITHM = "HS256"
TOUCH_EVERY = 30.0                      # seconds between writes of "last seen"
_MEM_LOGIN_LOCK = threading.Lock()
_MEM_LOGIN_COUNTS: dict[str, int] = {}
_MEM_LOGIN_MAX = 4096


@dataclass(frozen=True)
class Tokens:
    access: str
    refresh: str
    expires_in: int
    user: Actor


def _actor(user: User, session_id: str, ip: str) -> Actor:
    return Actor(user.id, user.username, user.role, user.display_name, user.must_change, session_id, ip)


def _access(core: Core, user: User, session_id: str) -> str:
    now = int(core.clock())
    claims = {"sub": user.id, "sid": session_id, "iat": now, "exp": now + core.settings.access_ttl}
    return jwt.encode(claims, core.settings.signing_secret(), algorithm=ALGORITHM)


def _limit_address(core: Core, ip: str) -> None:
    """At most `login_per_minute` attempts per address in each minute (Redis with in-memory fallback)."""
    if not ip:
        return
    minute = int(core.clock() // 60)
    key = f"autopwn:login:{ip}:{minute}"
    count: int | None = None
    if core.redis is not None:
        try:
            pipe = core.redis.pipeline()
            count, _ = pipe.incr(key).expire(key, 120).execute()
        except Exception:
            count = None
    if count is None:
        with _MEM_LOGIN_LOCK:
            if len(_MEM_LOGIN_COUNTS) >= _MEM_LOGIN_MAX:
                stale = [k for k in _MEM_LOGIN_COUNTS if not k.endswith(f":{minute}")]
                for k in stale:
                    _MEM_LOGIN_COUNTS.pop(k, None)
                if len(_MEM_LOGIN_COUNTS) >= _MEM_LOGIN_MAX:
                    _MEM_LOGIN_COUNTS.pop(next(iter(_MEM_LOGIN_COUNTS)))
            count = _MEM_LOGIN_COUNTS.get(key, 0) + 1
            _MEM_LOGIN_COUNTS[key] = count
    if count > core.settings.login_per_minute:
        raise TooMany("too many attempts from this address, try again in a minute", "rate_limit",
                      int(60 - core.clock() % 60) + 1)


def _count_attempt(core: Core, username: str) -> float | None:
    """Counts the attempt before the password is checked, so parallel guesses count too. Returns when the
    lock ends if the username is locked already."""
    now = core.clock()
    with core.db.session() as s:
        insert = (postgresql if core.db.engine.dialect.name == "postgresql" else sqlite).insert
        s.execute(insert(Lockout).values(username=username, failures=0).on_conflict_do_nothing())
        row = s.scalars(select(Lockout).where(Lockout.username == username).with_for_update()).one()
        if row.locked_until and row.locked_until > now:
            return row.locked_until
        if row.locked_until:                            # the lock is over
            row.failures, row.locked_until = 0, None
        row.failures += 1
        if row.failures >= core.settings.lockout_attempts:
            row.locked_until = now + core.settings.lockout_minutes * 60
    return None


def login(core: Core, username: str, password: str, *, ip: str = "", user_agent: str = "") -> Tokens:
    _limit_address(core, ip)
    username = username.strip().lower()[:64]
    if locked_until := _count_attempt(core, username):
        wait = int(locked_until - core.clock()) + 1
        raise TooMany(f"too many wrong passwords, try again in {-(-wait // 60)} minute(s)", "locked", wait)
    with core.db.session() as s:
        user = s.scalar(select(User).where(User.username == username))
        good = verify_password(user.password_hash if user else None, password)
        if good and user.active:
            return _start(core, s, user, password, ip, user_agent)
        audit.record(core, s, Actor("", user.username if user else "unknown", "", ip=ip), "login.failed", username=username)
    raise NotSignedIn("wrong username or password", "bad_credentials")


def _start(core: Core, s: Session, user: User, password: str, ip: str, user_agent: str) -> Tokens:
    if needs_rehash(user.password_hash):
        user.password_hash = hash_password(password)
    if (lock := s.get(Lockout, user.username)) is not None:
        s.delete(lock)
    now, secret = core.clock(), token()
    session = LoginSession(id=new_id(), user_id=user.id, refresh_hash=token_hash(secret), ip=ip, user_agent=user_agent[:300],
                           created_at=now, last_seen_at=now)
    s.add(session)
    actor = _actor(user, session.id, ip)
    audit.record(core, s, actor, "login")
    return Tokens(_access(core, user, session.id), f"{session.id}.{secret}", core.settings.access_ttl, actor)


def _live(core: Core, s: Session, session_id: str, *, lock: bool = False) -> tuple[LoginSession, User]:
    query = select(LoginSession, User).join(User, LoginSession.user_id == User.id).where(LoginSession.id == session_id)
    found = s.execute(query.with_for_update(of=LoginSession) if lock else query).one_or_none()
    now = core.clock()
    if found is None or found[0].revoked_at or not found[1].active:
        raise NotSignedIn("the session has ended, sign in again", "session_ended")
    session, user = found
    if now - session.created_at > core.settings.refresh_ttl or now - session.last_seen_at > core.settings.idle_timeout:
        raise NotSignedIn("the session has expired, sign in again", "session_ended")
    return session, user


def verify(core: Core, access_token: str, *, ip: str = "") -> Actor:
    """Who this access token belongs to. The session is checked too, so signing out works at once."""
    try:
        claims = jwt.decode(access_token, core.settings.signing_secret(), algorithms=[ALGORITHM],
                            options={"require": ["exp", "sub", "sid"], "verify_exp": False, "verify_iat": False})
    except jwt.PyJWTError:
        raise NotSignedIn("sign in first") from None
    if claims["exp"] < core.clock():
        raise NotSignedIn("the access token has expired", "token_expired")
    with core.db.session() as s:
        session, user = _live(core, s, claims["sid"])
        if core.clock() - session.last_seen_at >= TOUCH_EVERY:
            s.execute(update(LoginSession).where(LoginSession.id == session.id).values(last_seen_at=core.clock()))
        return _actor(user, session.id, ip)


def refresh(core: Core, refresh_token: str, *, ip: str = "") -> Tokens:
    session_id, _, secret = refresh_token.partition(".")
    with core.db.session() as s:
        session, user = _live(core, s, session_id, lock=True)
        actor = _actor(user, session.id, ip)
        copied = not secrets.compare_digest(session.refresh_hash, token_hash(secret))
        if copied:                                      # someone else has used it: neither of them stays signed in
            session.revoked_at = core.clock()
            audit.record(core, s, actor, "session.reused_token")
        else:
            fresh = token()
            session.refresh_hash, session.last_seen_at = token_hash(fresh), core.clock()
            return Tokens(_access(core, user, session.id), f"{session.id}.{fresh}", core.settings.access_ttl, actor)
    raise NotSignedIn("this sign-in was used from somewhere else, sign in again", "session_ended")


def logout(core: Core, actor: Actor) -> None:
    with core.db.session() as s:
        end_sessions(s, core.clock(), LoginSession.id == actor.session_id)
        audit.record(core, s, actor, "logout")


def end_sessions(s: Session, now: float, *which) -> int:
    return s.execute(update(LoginSession).where(*which, LoginSession.revoked_at.is_(None)).values(revoked_at=now)).rowcount


def change_password(core: Core, actor: Actor, current: str, new: str) -> None:
    """Ends every other session of the user."""
    if problem := password_problem(new, actor.username):
        raise Invalid(problem, "weak_password")
    with core.db.session() as s:
        user = s.get(User, actor.id)
        if not verify_password(user.password_hash, current):
            raise Invalid("the current password is wrong", "bad_credentials")
        if verify_password(user.password_hash, new):
            raise Invalid("choose a password different from the current one", "weak_password")
        user.password_hash, user.must_change = hash_password(new), False
        now = core.clock()
        end_sessions(s, now, LoginSession.user_id == user.id, LoginSession.id != actor.session_id)
        from . import tokens
        tokens.revoke_all(s, user.id, now)
        audit.record(core, s, actor, "password.changed")
