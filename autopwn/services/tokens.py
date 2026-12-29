"""Personal access tokens, for tools that speak MCP. A token is its user: same rights, never more."""
from __future__ import annotations

from dataclasses import dataclass, replace

from sqlalchemy import func, select, update

from ..db.tables import ApiToken, LabAccess, User
from . import audit
from .access import Permissions
from .core import Actor, Core
from .errors import Conflict, Forbidden, Invalid, NotFound, NotSignedIn
from .permissions import effective_permissions, require_permission
from .security import token, token_hash

PREFIX = "apt_"
MAX_TOKENS = 10


@dataclass(frozen=True)
class NewToken:
    """The value is shown once."""
    row: ApiToken
    value: str


def create(core: Core, actor: Actor, name: str) -> NewToken:
    if not 0 < len(name := name.strip()) <= 80:
        raise Invalid("give the token a name of at most 80 characters")
    with core.db.session() as s:
        require_permission(s, actor, "tokens.manage")
        _may_use_ai(s, actor)
        live = select(func.count()).select_from(ApiToken).where(ApiToken.user_id == actor.id, ApiToken.revoked_at.is_(None))
        if s.scalar(live) >= MAX_TOKENS:
            raise Conflict(f"you have {MAX_TOKENS} tokens, revoke one first", "token_limit")
        value = PREFIX + token()
        row = ApiToken(user_id=actor.id, name=name, token_hash=token_hash(value), scopes=["mcp"], created_at=core.clock())
        s.add(row)
        s.flush()
        audit.record(core, s, actor, "token.created", token=row.id, name=name)
        return NewToken(row, value)


def _may_use_ai(s, actor: Actor) -> None:
    """A student needs the `ai` permission in at least one lab."""
    if effective_permissions(s, actor).effective_role != "student":
        return
    given = s.scalars(select(LabAccess.permissions).where(LabAccess.user_id == actor.id)).all()
    if not any(Permissions.parse(p).ai for p in given):
        raise Forbidden("your permissions do not include the AI agent", "not_permitted")


def listing(core: Core, actor: Actor) -> list[ApiToken]:
    with core.db.session() as s:
        return list(s.scalars(select(ApiToken).where(ApiToken.user_id == actor.id, ApiToken.revoked_at.is_(None))
                              .order_by(ApiToken.created_at.desc())))


def revoke(core: Core, actor: Actor, token_id: str) -> None:
    with core.db.session() as s:
        row = s.get(ApiToken, token_id)
        if row is None or row.user_id != actor.id or row.revoked_at:
            raise NotFound("no such token")
        row.revoked_at = core.clock()
        audit.record(core, s, actor, "token.revoked", token=row.id, name=row.name)


def revoke_all(s, user_id: str, now: float) -> int:
    """Revoke every active Personal Access Token for `user_id`."""
    return s.execute(
        update(ApiToken)
        .where(ApiToken.user_id == user_id, ApiToken.revoked_at.is_(None))
        .values(revoked_at=now)
    ).rowcount


def verify(core: Core, value: str, *, ip: str = "") -> Actor:
    """The user behind a token, acting through a tool."""
    with core.db.session() as s:
        found = s.execute(select(ApiToken, User).join(User, ApiToken.user_id == User.id).where(
            ApiToken.token_hash == token_hash(value), ApiToken.revoked_at.is_(None), User.active)).one_or_none()
        if found is None or not value.startswith(PREFIX):
            raise NotSignedIn("this token is not valid", "invalid_token")
        row, user = found
        if user.must_change:
            raise NotSignedIn("sign in to the dashboard and change your temporary password first", "password_change_required")
        row.last_used_at = core.clock()
        return replace(Actor(user.id, user.username, user.role, user.display_name, ip=ip), kind="agent")
