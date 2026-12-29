"""Accounts. Administrators manage all of them; supervisors make student accounts in their labs."""
from __future__ import annotations

import csv
import io
import re
from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..db.paging import Page, page
from ..db.tables import LabAccess, Lockout, LoginSession, User
from . import audit
from .access import ROLES, access_to
from .auth import end_sessions
from .core import Actor, Core
from .errors import Conflict, Forbidden, Invalid, NotFound
from .permissions import has_permission, require_permission
from .security import USERNAME, hash_password, password_problem, temporary_password

EMAIL = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,189}\.[^@\s]{2,}$")
MAX_IMPORT = 500
SYSTEM = Actor("", "server", "admin", kind="system")        # commands run on the server itself


@dataclass(frozen=True)
class NewUser:
    username: str
    role: str = "student"
    display_name: str = ""
    email: str = ""
    student_number: str = ""
    group_name: str = ""


@dataclass(frozen=True)
class Created:
    """The temporary password is shown once and never stored."""
    user: User
    password: str


@dataclass(frozen=True)
class ImportLine:
    username: str
    password: str = ""
    error: str = ""


def add(s: Session, new: NewUser, password: str = "") -> Created:
    """Make the account. Without a password it gets a temporary one, to be changed at the first login."""
    username = new.username.strip().lower()
    if not USERNAME.match(username):
        raise Invalid("a username has 3 to 32 characters: a-z, 0-9, dot, dash, underscore", "invalid_username")
    if new.role not in ROLES:
        raise Invalid(f"a role is one of {', '.join(ROLES)}")
    if new.email and not EMAIL.match(new.email):
        raise Invalid("that is not an email address", "invalid_email")
    if s.scalar(select(User.id).where(User.username == username)):
        raise Conflict(f"'{username}' is taken", "username_taken")
    secret = password or temporary_password()
    user = User(username=username, role=new.role, display_name=new.display_name.strip()[:120], email=new.email.strip(),
                student_number=new.student_number.strip()[:64], group_name=new.group_name.strip()[:120],
                password_hash=hash_password(secret), must_change=not password)
    s.add(user)
    s.flush()
    return Created(user, secret)


def create(core: Core, actor: Actor, new: NewUser) -> Created:
    with core.db.session() as s:
        require_permission(s, actor, "users.manage")
        made = add(s, new)
        audit.record(core, s, actor, "user.created", user=made.user.username, role=made.user.role)
        return made


def listing(core: Core, actor: Actor, *, role: str | None = None, limit: int = 50, after: str | None = None) -> Page[User]:
    with core.db.session() as s:
        require_permission(s, actor, "users.manage")
        query = select(User) if role is None else select(User).where(User.role == role)
        return page(s, query, (User.username,), limit=limit, after=after, descending=False)


def get(core: Core, actor: Actor, user_id: str) -> User:
    with core.db.session() as s:
        if user_id != actor.id:
            require_permission(s, actor, "users.manage")
        return _user(s, user_id)


def _user(s: Session, user_id: str) -> User:
    if (user := s.get(User, user_id)) is None:
        raise NotFound("no such user")
    return user


PROFILE = ("display_name", "email", "student_number", "group_name")


def update_profile(core: Core, actor: Actor, user_id: str, **values: str | None) -> User:
    """People change their own name and email; the rest is for administrators."""
    values = {k: v.strip() for k, v in values.items() if v is not None}
    with core.db.session() as s:
        if user_id != actor.id or set(values) - {"display_name", "email"}:
            require_permission(s, actor, "users.manage")
        if values.get("email") and not EMAIL.match(values["email"]):
            raise Invalid("that is not an email address", "invalid_email")
        user = _user(s, user_id)
        before = {name: getattr(user, name) for name in PROFILE}
        for name, value in values.items():
            setattr(user, name, value)
        audit.record(core, s, actor, "user.updated", user=user.username, **audit.changes(before, {**before, **values}))
        return user


def set_active(core: Core, actor: Actor, user_id: str, active: bool) -> User:
    """A disabled account is signed out everywhere at once."""
    with core.db.session() as s:
        require_permission(s, actor, "users.manage")
        user = _user(s, user_id)
        if not active:
            _keep_an_admin(s, user)
            now = core.clock()
            end_sessions(s, now, LoginSession.user_id == user.id)
            from . import tokens
            tokens.revoke_all(s, user.id, now)
        before, user.active = user.active, active
        audit.record(core, s, actor, "user.active", user=user.username, before=before, after=active)
        return user


def set_role(core: Core, actor: Actor, user_id: str, role: str) -> User:
    """Between staff roles only: a student's work belongs to a student."""
    with core.db.session() as s:
        require_permission(s, actor, "users.manage")
        user = _user(s, user_id)
        if user.role == "student" or role not in ("admin", "supervisor", "viewer"):
            raise Invalid("only a staff account can change between admin, supervisor and viewer", "invalid_role")
        if role != "admin":
            _keep_an_admin(s, user)
        before, user.role = user.role, role
        now = core.clock()
        end_sessions(s, now, LoginSession.user_id == user.id)
        from . import tokens
        tokens.revoke_all(s, user.id, now)
        audit.record(core, s, actor, "user.role", user=user.username, before=before, after=role)
        return user


def _keep_an_admin(s: Session, user: User) -> None:
    admins = s.scalars(select(User.id).where(User.role == "admin", User.active).with_for_update()).all()
    if admins == [user.id]:
        raise Conflict("this is the last active administrator", "last_admin")


def reset_password(core: Core, actor: Actor, user_id: str) -> Created:
    """A new temporary password. A supervisor may do it for a student all of whose labs are theirs (A5): otherwise
    adding someone's student to a lab would be a way to take the account over."""
    with core.db.session() as s:
        user = _user(s, user_id) if has_permission(s, actor, "users.reset_staff") else _own_student(s, actor, user_id)
        secret = temporary_password()
        user.password_hash, user.must_change = hash_password(secret), True
        now = core.clock()
        end_sessions(s, now, LoginSession.user_id == user.id)
        from . import tokens
        tokens.revoke_all(s, user.id, now)
        if (lock := s.get(Lockout, user.username)) is not None:
            s.delete(lock)
        audit.record(core, s, actor, "password.reset", user=user.username)
        return Created(user, secret)


def reset_by_name(core: Core, username: str) -> Created:
    """From the server's command line."""
    with core.db.session() as s:
        user_id = s.scalar(select(User.id).where(User.username == username.strip().lower()))
    if user_id is None:
        raise NotFound(f"there is no user '{username}'")
    return reset_password(core, SYSTEM, user_id)


def _own_student(s: Session, actor: Actor, user_id: str) -> User:
    if not has_permission(s, actor, "users.reset_student"):
        raise Forbidden("your role does not allow this (users.reset_student)")
    user = s.get(User, user_id)
    labs = s.scalars(select(LabAccess.lab_id).where(LabAccess.user_id == user_id)).all()
    if user is None or user.role != "student" or not labs or not all(manages(s, actor, lab) for lab in labs):
        raise NotFound("no such user")
    return user


def manages(s: Session, actor: Actor, lab_id: str) -> bool:
    try:
        return access_to(s, actor, lab_id).role in ("admin", "supervisor")
    except NotFound:
        return False


def read_roster(text: str) -> list[NewUser]:
    """CSV: username, name, email, student number, group. A header line is optional."""
    people = []
    for row in csv.reader(io.StringIO(text.lstrip("﻿"))):
        cells = [c.strip() for c in row] + [""] * 5
        if not cells[0] or cells[0].startswith("#") or (not people and cells[0].lower() in ("username", "user", "login")):
            continue
        people.append(NewUser(cells[0], "student", *cells[1:5]))
    if not 0 < len(people) <= MAX_IMPORT:
        raise Invalid(f"a roster has 1 to {MAX_IMPORT} students", "invalid_roster")
    return people


def import_students(core: Core, actor: Actor, text: str) -> list[ImportLine]:
    """Each line on its own: one bad line does not stop the others."""
    with core.db.session() as s:
        require_permission(s, actor, "users.manage")
    lines = []
    for person in read_roster(text):
        try:
            lines.append(ImportLine(person.username, create(core, actor, person).password))
        except (Invalid, Conflict) as e:
            lines.append(ImportLine(person.username, error=str(e)))
    return lines


def make_admin(core: Core, username: str, password: str) -> User:
    """The first administrator, from the server's command line."""
    if problem := password_problem(password, username.lower()):
        raise Invalid(problem, "weak_password")
    with core.db.session() as s:
        made = add(s, NewUser(username, "admin"), password)
        audit.record(core, s, SYSTEM, "user.created", user=made.user.username, role="admin")
        return made.user
