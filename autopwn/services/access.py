"""Who may do what: the RBAC matrix of docs/architecture/03-api-and-roles.md section 2, in one place.

all    any lab            own    labs the user manages        read  labs the user can see
slice  a student's own results, inside their permissions     none  refused
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, fields
from typing import Any

from sqlalchemy.orm import Session

from ..db.tables import AgentSession, Lab, LabAccess, User
from ..domain import TECHNIQUES, RulesOfEngagement, from_dict
from ..domain.scope import Scope
from .core import Actor
from .errors import Forbidden, Invalid, NotFound

ROLES = ("admin", "supervisor", "viewer", "student")
_STAFF_WRITE = ("all", "own", "none", "none")
_ADMIN = ("all", "none", "none", "none")
_READ = ("all", "own", "read", "none")
_WITH_STUDENTS = ("all", "own", "none", "slice")
MATRIX: dict[str, tuple[str, str, str, str]] = {
    "users.manage": _ADMIN, "users.create_student": _STAFF_WRITE, "users.reset_staff": _ADMIN,
    "users.reset_student": _STAFF_WRITE, "labs.create": _ADMIN, "labs.delete": _ADMIN, "labs.configure": _ADMIN,
    # A student asks to join a lab; an admin approves or rejects. Global (not per-lab) actions.
    "lab.request": ("none", "none", "none", "all"), "lab.approve": _ADMIN,
    "members.manage": _STAFF_WRITE, "members.manage_staff": _ADMIN,
    "assets.criticality": _STAFF_WRITE, "scans.start": _WITH_STUDENTS,
    "scans.cancel": _WITH_STUDENTS, "schedules.manage": _STAFF_WRITE, "approvals.decide": _STAFF_WRITE,
    "results.read": ("all", "own", "read", "slice"), "evidence.raw": _READ, "findings.set_status": _STAFF_WRITE,
    "findings.remediation": _STAFF_WRITE, "findings.defensive": _STAFF_WRITE, "findings.retest": _WITH_STUDENTS,
    "findings.sign_off": _STAFF_WRITE,
    "reports.create": _WITH_STUDENTS, "reports.read": ("all", "own", "read", "slice"),
    # Q5 / G93 (supersedes G88): admin has full superuser access including agent chat and tools.
    "agent.chat": _WITH_STUDENTS,
    "agent.plan_approve": ("session", "session", "none", "session"),
    "tokens.manage": _WITH_STUDENTS,
    "audit.read": _READ, "audit.verify": _READ,
    "alerts.read": _READ, "alerts.ack": _STAFF_WRITE,
    "system.read": _ADMIN, "models.manage": _ADMIN, "models.choose": _WITH_STUDENTS,
    "permissions.manage": _ADMIN,
    "skills.manage_shared": _STAFF_WRITE, "skills.manage_personal": ("all", "all", "none", "all"),
    "llm.usage.read": _WITH_STUDENTS,
    "tools.recon": _WITH_STUDENTS, "tools.web_crawl": _WITH_STUDENTS, "tools.http_craft": _WITH_STUDENTS,
    "tools.browser_inspect": _WITH_STUDENTS, "tools.browser_interact": _WITH_STUDENTS, "tools.browser_eval": _WITH_STUDENTS,
    "tools.intrusive": _WITH_STUDENTS, "tools.findings_write": _WITH_STUDENTS,
    "password.change_own": ("all", "all", "all", "all"),
}
VALIDATION = ("off", "approval", "allowed")
AUTONOMY_MODES = ("supervised", "cyber_range_auto")
STUDENT_SLICE_POLICIES = ("isolated", "lab_scope")


@dataclass(frozen=True)
class Permissions:
    """What a student may do in one lab. It never goes beyond the lab's rules of engagement."""
    discovery: bool = True
    port_scan: bool = True
    vuln_scan: bool = True
    web: bool = True
    validation: str = "approval"                        # every check needs an approval, or only the intrusive ones
    report_export: bool = True
    ai: bool = True
    token_budget: int = 0                               # 0 = the server's default

    @classmethod
    def parse(cls, values: dict[str, Any]) -> Permissions:
        known = {f.name: f for f in fields(cls)}
        for name, value in values.items():
            if name not in known:
                raise Invalid(f"unknown permission '{name}'")
            if name == "validation" and value not in VALIDATION:
                raise Invalid(f"validation is one of {', '.join(VALIDATION)}")
            if name == "token_budget" and (type(value) is not int or value < 0):
                raise Invalid("token_budget is a whole number, 0 or more")
            if known[name].type == "bool" and type(value) is not bool:
                raise Invalid(f"{name} is true or false")
        return cls(**values)

    def allows(self, technique: str) -> bool:
        return self.validation != "off" if technique == "validation" else bool(getattr(self, technique))

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class Access:
    """One user in one lab."""
    lab: Lab
    role: str                                           # admin | supervisor | viewer | student, in this lab
    permissions: Permissions | None = None              # students only
    slice: list[str] | None = None

    @property
    def is_student(self) -> bool:
        return self.role == "student"

    def owner_filter(self, actor: Actor) -> str | None:
        """A student sees only their own rows: the owner id to filter by, else None."""
        return actor.id if self.is_student else None

    @property
    def scope(self) -> Scope:
        return Scope(self.lab.scope.get("in_scope", []), self.lab.scope.get("out_of_scope", []), self.slice)

    @property
    def roe(self) -> RulesOfEngagement:
        return from_dict(RulesOfEngagement, self.lab.roe)

    @property
    def autonomy_mode(self) -> str:
        raw = str((self.lab.roe or {}).get("autonomy_mode") or "supervised") if isinstance(self.lab.roe, dict) else "supervised"
        return raw if raw in AUTONOMY_MODES else "supervised"

    @property
    def auto_approve_intrusive(self) -> bool:
        if not isinstance(self.lab.roe, dict):
            return False
        return bool(self.lab.roe.get("auto_approve_intrusive", False))

    @property
    def student_slice_policy(self) -> str:
        raw = str((self.lab.roe or {}).get("student_slice_policy") or "isolated") if isinstance(self.lab.roe, dict) else "isolated"
        return raw if raw in STUDENT_SLICE_POLICIES else "isolated"

    def techniques(self) -> list[str]:
        return [t for t in TECHNIQUES if self.roe.allows(t) and (self.permissions is None or self.permissions.allows(t))]


def rule(role: str, action: str) -> str:
    return MATRIX[action][ROLES.index(role)]


def require_role(actor: Actor, action: str) -> None:
    """For an action that is about no lab in particular."""
    if rule(actor.role, action) == "none":
        raise Forbidden(f"your role does not allow this ({action})")


def build_access(actor: Actor, lab: Lab, member: LabAccess | None) -> Access:
    """Build Access from an already-loaded Lab and optional LabAccess row (avoids N+1 queries)."""
    if actor.role == "admin":
        return Access(lab, "admin")
    if member is None:
        raise NotFound("no such lab")
    # The account's role is a ceiling: a viewer added to a lab as a supervisor still only looks.
    role = actor.role if actor.role in ("viewer", "student") else "supervisor" if member.access == "owner" else member.access
    if role != "student":
        return Access(lab, role)
    return Access(lab, role, Permissions.parse(member.permissions), list(member.slice))


def access_to(s: Session, actor: Actor, lab_id: str) -> Access:
    """The user's place in a lab. A lab they are not in does not exist for them."""
    lab = s.get(Lab, lab_id)
    if lab is None:
        raise NotFound("no such lab")
    if actor.role == "admin":
        return Access(lab, "admin")
    return build_access(actor, lab, s.get(LabAccess, (lab_id, actor.id)))


def authorize(s: Session, actor: Actor, action: str, lab_id: str) -> Access:
    """The user's access to the lab, enforced via `effective_permissions` (including overrides)."""
    from . import permissions

    access = access_to(s, actor, lab_id)
    eff = permissions.effective_permissions(s, actor, access.lab)
    if not eff.allows(action):
        src = eff.sources.get(action)
        if src == "inactive":
            raise Forbidden("the account is not active", "inactive")
        if src == "empty_slice":
            raise Forbidden(
                "no target slice is assigned in this lab; access is read-only until a supervisor assigns targets",
                "no_slice_assigned",
            )
        if src == "lab_permissions":
            raise Forbidden(f"your permissions in this lab do not allow this ({action})", "not_permitted")
        raise Forbidden(f"your role does not allow this ({action})")
    return access


def historical_session(
    s: Session,
    actor: Actor,
    session_id: str,
    *,
    lock: bool = False,
    for_delete: bool = False,
) -> tuple[AgentSession, bool, str]:
    """Load an owner-only agent session, allowing removed members read-only historical access (Q4).

    Returns `(session, read_only, read_only_reason)` where `read_only_reason` is one of:
    `""`, `"removed_from_lab"`, `"no_slice_assigned"`, `"ai_disabled"`, `"permission_denied"`.
    """
    from sqlalchemy import select

    from . import permissions

    query = select(AgentSession).where(AgentSession.id == session_id)
    if lock:
        query = query.with_for_update() if for_delete else query.with_for_update(key_share=True)
    row = s.scalars(query).one_or_none()
    if row is None or row.owner_id != actor.id:
        raise NotFound("no such session")
    user = s.get(User, actor.id)
    if user is None or not user.active:
        return row, True, "permission_denied"
    try:
        access = access_to(s, actor, row.lab_id)
    except NotFound:
        return row, True, "removed_from_lab"
    eff = permissions.effective_permissions(s, actor, access.lab)
    chat_src = eff.sources.get("agent.chat")
    if chat_src == "empty_slice":
        return row, True, "no_slice_assigned"
    if chat_src == "lab_permissions":
        return row, True, "ai_disabled"
    if not eff.allows("agent.chat"):
        return row, True, "permission_denied"
    return row, False, ""
