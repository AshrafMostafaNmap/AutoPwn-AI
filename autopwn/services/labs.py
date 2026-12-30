"""Labs and the people in them. Administrators own the lab's rules; supervisors own its students (G8, G10)."""
from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..db.findings import rescore
from ..db.tables import AgentSession, Approval, FindingRow, Lab, LabAccess, LabRequest, ScanRow, ToolRun, User
from ..domain import Exposure, RulesOfEngagement, TimeWindow, from_dict, to_dict
from ..domain.scope import Scope, network
from . import accounts, audit, events
from .access import AUTONOMY_MODES, STUDENT_SLICE_POLICIES, Access, Permissions, authorize, build_access
from .accounts import Created, ImportLine, NewUser
from .core import Actor, Core
from .errors import Conflict, Forbidden, Invalid, NotFound
from .permissions import effective_permissions, has_permission, require_permission
from .scans import count_active

_NAME = re.compile(r"^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$")
RULES = ("name", "scope", "roe", "exposure", "window", "hosts", "authorization", "locked")
REQUEST_FILTER_STATUSES = frozenset({"pending", "approved", "rejected", ""})
_ACTIVE_TOOL_RUNS = ("queued", "running", "awaiting_approval")
_ACTIVE_SESSIONS = ("running", "awaiting_approval")


@dataclass(frozen=True)
class LabView:
    lab: Lab
    access: Access


@dataclass(frozen=True)
class Member:
    user: User
    access: str
    permissions: Permissions
    slice: list[str]
    scans: int = 0
    findings: int = 0


@dataclass(frozen=True)
class CatalogLab:
    """One lab as a student discovering it may see it: name and supervisor only, never its rules."""
    lab_id: str
    name: str
    supervisor: str          # a supervisor's username, or ""
    status: str              # none | pending | approved | rejected | member


@dataclass(frozen=True)
class JoinRequestView:
    lab_id: str
    lab_name: str
    user: str                # the requester's user id (the membership key and the approve/reject path)
    username: str            # the requester's username, for display
    status: str
    note: str
    requested_at: float
    decided_by: str
    decided_at: float | None


# ── the lab ──

def listing(core: Core, actor: Actor) -> list[LabView]:
    with core.db.session() as s:
        eff = effective_permissions(s, actor)
        if not eff.active:
            return []
        if eff.effective_role == "admin":
            rows = s.scalars(select(Lab).order_by(Lab.name)).all()
            return [LabView(lab, build_access(actor, lab, None)) for lab in rows]
        joined = s.execute(
            select(Lab, LabAccess)
            .join(LabAccess, LabAccess.lab_id == Lab.id)
            .where(LabAccess.user_id == actor.id)
            .order_by(Lab.name)
        ).all()
        return [LabView(lab, build_access(actor, lab, member)) for lab, member in joined]


def _view(s: Session, actor: Actor, lab_id: str, action: str = "results.read") -> LabView:
    access = authorize(s, actor, action, lab_id)
    return LabView(access.lab, access)


def get(core: Core, actor: Actor, lab_id: str) -> LabView:
    with core.db.session() as s:
        return _view(s, actor, lab_id)


def create(core: Core, actor: Actor, values: dict[str, Any]) -> Lab:
    with core.db.session() as s:
        require_permission(s, actor, "labs.create")
        lab = Lab(name="", owner_id=actor.id, scope={}, roe={}, hosts={}, created_at=core.clock())
        _apply(core, s, lab, {"scope": {}, "roe": {}, "name": "", **values})
        if not lab.scope.get("in_scope"):
            raise Invalid("a lab needs at least one in-scope IP or CIDR", "empty_scope")
        s.add(lab)
        s.flush()
        audit.record(core, s, actor, "lab.created", lab.id, after=_rules(lab))
        return lab


def update(core: Core, actor: Actor, lab_id: str, values: dict[str, Any]) -> Lab:
    """Any of RULES. The trail keeps the old and the new value."""
    now = core.clock()
    stopped_events: list[tuple[str, str]] = []
    expired_approvals = 0
    with core.db.session() as s:
        lab = authorize(s, actor, "labs.configure", lab_id).lab
        before = _rules(lab)
        old_scope = dict(lab.scope or {})
        _apply(core, s, lab, values)
        if before["exposure"] != lab.exposure:
            rescore(s, lab)
        if "scope" in values and before["scope"] != lab.scope:
            stopped_events, expired_approvals = _halt_newly_empty_students(s, lab, old_scope, now)
        audit.record(core, s, actor, "lab.updated", lab.id, **audit.changes(before, _rules(lab)))
    publish_halt_events(core, lab_id, stopped_events, expired_approvals)
    return lab


def _halt_newly_empty_students(
    s: Session,
    lab: Lab,
    old_scope: dict[str, Any],
    now: float,
) -> tuple[list[tuple[str, str]], int]:
    """Halt active runs/sessions for students whose effective slice became empty after a lab scope edit."""
    students = s.scalars(
        select(LabAccess).where(LabAccess.lab_id == lab.id, LabAccess.access == "student")
    ).all()
    stopped: list[tuple[str, str]] = []
    expired = 0
    for member in students:
        had_targets = Scope(old_scope.get("in_scope", []), old_scope.get("out_of_scope", []), list(member.slice)).has_effective_targets()
        has_targets = Scope(lab.scope.get("in_scope", []), lab.scope.get("out_of_scope", []), list(member.slice)).has_effective_targets()
        if had_targets and not has_targets:
            stats = halt_member_activity(s, lab.id, member.user_id, now, reason="target slice excluded by lab scope")
            stopped.extend((member.user_id, sid) for sid in stats.stopped_sids)
            expired += stats.expired_approvals
    return stopped, expired


def _rules(lab: Lab) -> dict[str, Any]:
    return {name: getattr(lab, name) for name in RULES}


def _apply(core: Core, s: Session, lab: Lab, values: dict[str, Any]) -> None:
    if unknown := set(values) - set(RULES):
        raise Invalid(f"a lab has no '{sorted(unknown)[0]}'")
    checks = {"name": _name, "scope": _scope, "roe": _roe, "window": _window, "hosts": _hosts, "exposure": _exposure,
              "authorization": lambda value: _authorization(core, value), "locked": bool}
    for name, value in values.items():
        setattr(lab, name, checks[name](value))
    with s.no_autoflush:
        if s.scalar(select(Lab.id).where(func.lower(Lab.name) == lab.name.lower(), Lab.id != (lab.id or ""))):
            raise Conflict(f"there is already a lab called '{lab.name}'", "name_taken")


def _name(value: str) -> str:
    if not 0 < len(value := value.strip()) <= 120:
        raise Invalid("a lab needs a name of at most 120 characters")
    return value


def _scope(value: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise Invalid("scope must be an object", "invalid_scope")
    scope = Scope([_entry(e) for e in value.get("in_scope", [])], [_entry(e) for e in value.get("out_of_scope", [])])
    if problems := scope.problems():
        raise Invalid("; ".join(problems), "invalid_scope")
    return {"in_scope": scope.in_scope, "out_of_scope": scope.out_of_scope}


def _entry(value: str) -> str:
    net = network(value)
    if net is None:
        return value.strip()
    return str(net) if net.num_addresses > 1 else str(net.network_address)


def autonomy_of(roe: dict[str, Any] | None) -> tuple[str, bool]:
    """Read `(autonomy_mode, auto_approve_intrusive)` from a lab's `roe` JSON."""
    if not isinstance(roe, dict):
        return "supervised", False
    mode = str(roe.get("autonomy_mode") or "supervised")
    return (mode if mode in AUTONOMY_MODES else "supervised"), bool(roe.get("auto_approve_intrusive", False))


def student_slice_policy_of(roe: dict[str, Any] | None) -> str:
    """Read `student_slice_policy` from a lab's `roe` JSON (defaults to fail-closed `'isolated'`)."""
    if not isinstance(roe, dict):
        return "isolated"
    policy = str(roe.get("student_slice_policy") or "isolated")
    return policy if policy in STUDENT_SLICE_POLICIES else "isolated"


def _roe(value: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise Invalid("roe must be an object", "invalid_rules")
    autonomy_mode = value.get("autonomy_mode", "supervised")
    if autonomy_mode not in AUTONOMY_MODES:
        raise Invalid(f"autonomy_mode is one of {', '.join(AUTONOMY_MODES)}", "invalid_rules")
    auto_approve_intrusive = value.get("auto_approve_intrusive", False)
    if type(auto_approve_intrusive) is not bool:
        raise Invalid("auto_approve_intrusive must be true or false", "invalid_rules")
    student_slice_policy = value.get("student_slice_policy", "isolated")
    if student_slice_policy not in STUDENT_SLICE_POLICIES:
        raise Invalid(f"student_slice_policy is one of {', '.join(STUDENT_SLICE_POLICIES)}", "invalid_rules")
    roe = from_dict(RulesOfEngagement, value)
    if problems := roe.problems():
        raise Invalid("; ".join(problems), "invalid_rules")
    return {
        **to_dict(roe),
        "autonomy_mode": autonomy_mode,
        "auto_approve_intrusive": auto_approve_intrusive,
        "student_slice_policy": student_slice_policy,
    }


def _window(value: dict[str, Any] | None) -> dict[str, Any] | None:
    if value is None:
        return None
    window = from_dict(TimeWindow, value)
    if problems := window.problems():
        raise Invalid("; ".join(problems), "invalid_window")
    return to_dict(window)


def _hosts(value: dict[str, str]) -> dict[str, str]:
    """Names the lab resolves itself (G26). An address outside the scope is allowed here: scanning it is still refused."""
    if not isinstance(value, dict):
        raise Invalid("hosts must be an object", "invalid_hosts")
    hosts = {}
    for name, address in value.items():
        name = name.strip().lower().rstrip(".")
        net = network(address)
        if not _NAME.match(name) or net is None or net.num_addresses != 1:
            raise Invalid(f"'{name}: {address}' is not a host name and an address", "invalid_hosts")
        hosts[name] = str(net.network_address)
    return hosts


def _exposure(value: str | None) -> str | None:
    if value is not None and value not in list(Exposure):
        raise Invalid(f"exposure is one of {', '.join(Exposure)}")
    return value


def _authorization(core: Core, value: dict[str, Any] | None) -> dict[str, Any] | None:
    """Who allowed the tests, when, and in which document. Nothing is scanned without it (R12)."""
    if value is None:
        return None
    by, ref, sha = (str(value.get(k) or "").strip() for k in ("authorized_by", "ref", "doc_sha256"))
    if not by or not ref:
        raise Invalid("an authorization names who gave it and its document", "invalid_authorization")
    if sha and not re.fullmatch(r"[0-9a-f]{64}", sha):
        raise Invalid("doc_sha256 is the SHA-256 of the document", "invalid_authorization")
    return {"authorized_by": by[:200], "ref": ref[:300], "doc_sha256": sha, "authorized_at": float(value.get("authorized_at") or core.clock())}


def clear_authorization(core: Core, actor: Actor, lab_id: str) -> Lab:
    """Clear the lab's authorization record. Nothing may be scanned until re-authorized (R12)."""
    with core.db.session() as s:
        lab = authorize(s, actor, "labs.configure", lab_id).lab
        before = lab.authorization
        lab.authorization = None
        audit.record(core, s, actor, "lab.authorization_cleared", lab.id, before=before)
        return lab


def delete(core: Core, actor: Actor, lab_id: str) -> None:
    """With everything in it. Its audit trail stays."""
    with core.db.session() as s:
        lab = authorize(s, actor, "labs.delete", lab_id).lab
        if count_active(s, lab_id):
            raise Conflict("the lab has scans in progress, cancel them first", "lab_busy")
        if s.scalar(select(func.count()).select_from(ToolRun).where(
            ToolRun.lab_id == lab_id, ToolRun.status.in_(_ACTIVE_TOOL_RUNS),
        )):
            raise Conflict("the lab has tool runs in progress, cancel them first", "lab_busy")
        if s.scalar(select(func.count()).select_from(AgentSession).where(
            AgentSession.lab_id == lab_id, AgentSession.status.in_(_ACTIVE_SESSIONS),
        )):
            raise Conflict("the lab has agent sessions in progress, cancel them first", "lab_busy")
        before = _rules(lab)
        s.delete(lab)
        s.flush()
        audit.record(core, s, actor, "lab.deleted", lab_id, before=before)


# ── members ──

def members(core: Core, actor: Actor, lab_id: str) -> list[Member]:
    with core.db.session() as s:
        authorize(s, actor, "members.manage", lab_id)
        scans = _counts(s, select(ScanRow.requested_by, func.count()).where(ScanRow.lab_id == lab_id).group_by(ScanRow.requested_by))
        findings = _counts(s, select(FindingRow.owner_id, func.count()).where(FindingRow.lab_id == lab_id).group_by(FindingRow.owner_id))
        rows = s.execute(select(LabAccess, User).join(User, LabAccess.user_id == User.id).where(LabAccess.lab_id == lab_id)
                         .order_by(User.username)).all()
        return [_member(row, user, scans.get(user.id, 0), findings.get(user.id, 0)) for row, user in rows]


def _counts(s: Session, query) -> dict[str, int]:
    return dict(s.execute(query).all())


def _member(row: LabAccess, user: User, scans: int = 0, findings: int = 0) -> Member:
    return Member(user, row.access, Permissions.parse(row.permissions), list(row.slice), scans, findings)


def add_member(core: Core, actor: Actor, lab_id: str, username: str, access: str = "student", *,
               permissions: dict[str, Any] | None = None, slice: Iterable[str] | None = None) -> Member:
    """Add an existing account. Supervisors add students, administrators anyone. Without an explicit slice,
    new students inherit the lab's `student_slice_policy` (empty/isolated by default)."""
    with core.db.session() as s:
        lab = authorize(s, actor, "members.manage", lab_id).lab
        user = s.scalar(select(User).where(User.username == username.strip().lower()))
        if user is None:
            raise NotFound(f"there is no user '{username}'")
        return _join(core, s, actor, lab, user, access, permissions or {}, slice)


def _default_student_slice(lab: Lab) -> list[str]:
    return list(lab.scope.get("in_scope", [])) if student_slice_policy_of(lab.roe) == "lab_scope" else []


def _join(core: Core, s: Session, actor: Actor, lab: Lab, user: User, access: str, permissions: dict[str, Any],
          slice: Iterable[str] | None) -> Member:
    if access != "student" and not has_permission(s, actor, "members.manage_staff", lab.id):
        raise Forbidden("only an administrator assigns staff to a lab")
    fits = {"student": ("student",), "viewer": ("viewer", "supervisor"), "supervisor": ("supervisor",)}
    if user.role not in fits.get(access, ()):
        raise Invalid(f"a {user.role} cannot be a lab's {access}", "invalid_role")
    if s.get(LabAccess, (lab.id, user.id)):
        raise Conflict(f"{user.username} is already in this lab", "already_member")
    student = access == "student"
    chosen_slice = _default_student_slice(lab) if slice is None else slice
    row = LabAccess(lab_id=lab.id, user_id=user.id, access=access, added_by=actor.username, added_at=core.clock(),
                    permissions=Permissions.parse(permissions).as_dict() if student else {},
                    slice=_slice(lab, chosen_slice) if student else [])
    s.add(row)
    s.flush()
    audit.record(core, s, actor, "member.added", lab.id, user=user.username, access=access, permissions=row.permissions, slice=row.slice)
    return _member(row, user)


def create_student(core: Core, actor: Actor, lab_id: str, new: NewUser, **kw: Any) -> tuple[Member, Created]:
    """A new student account that starts in this lab. The temporary password is shown once."""
    with core.db.session() as s:
        lab = authorize(s, actor, "users.create_student", lab_id).lab
        if new.role != "student":
            raise Forbidden("only an administrator makes staff accounts")
        made = accounts.add(s, new)
        member = _join(core, s, actor, lab, made.user, "student", kw.get("permissions") or {}, kw.get("slice"))
        return member, made


def import_students(core: Core, actor: Actor, lab_id: str, text: str) -> list[ImportLine]:
    """A CSV roster: new accounts are made and added. An existing username is an error on its line."""
    with core.db.session() as s:
        authorize(s, actor, "users.create_student", lab_id)
    lines = []
    for person in accounts.read_roster(text):
        try:
            lines.append(ImportLine(person.username, create_student(core, actor, lab_id, person)[1].password))
        except (Invalid, Conflict) as e:
            lines.append(ImportLine(person.username, error=str(e)))
    return lines


# ── access requests (discover → request → admin approves/rejects) ──

def _request_view(lab: Lab, req: LabRequest, username: str) -> JoinRequestView:
    return JoinRequestView(req.lab_id, lab.name, req.user_id, username, req.status, req.note,
                           req.requested_at, req.decided_by, req.decided_at)


def catalog(core: Core, actor: Actor) -> list[CatalogLab]:
    """Every lab by name only, with the caller's own status. Single joined query, zero N+1."""
    with core.db.session() as s:
        sup_sub = (
            select(LabAccess.lab_id, func.min(User.username).label("supervisor"))
            .join(User, User.id == LabAccess.user_id)
            .where(LabAccess.access == "supervisor")
            .group_by(LabAccess.lab_id)
            .subquery()
        )
        rows = s.execute(
            select(Lab.id, Lab.name, sup_sub.c.supervisor, LabAccess.user_id, LabRequest.status)
            .outerjoin(sup_sub, sup_sub.c.lab_id == Lab.id)
            .outerjoin(LabAccess, (LabAccess.lab_id == Lab.id) & (LabAccess.user_id == actor.id))
            .outerjoin(LabRequest, (LabRequest.lab_id == Lab.id) & (LabRequest.user_id == actor.id))
            .order_by(Lab.name)
        ).all()
        return [
            CatalogLab(lab_id, name, supervisor or "", "member" if member_uid else (req_status or "none"))
            for lab_id, name, supervisor, member_uid, req_status in rows
        ]


def request_to_join(core: Core, actor: Actor, lab_id: str, note: str = "") -> JoinRequestView:
    """A student asks to join a lab. Grants nothing: an admin must approve. Re-asking after a
    rejection flips the one row back to pending."""
    with core.db.session() as s:
        require_permission(s, actor, "lab.request")
        lab = s.get(Lab, lab_id)
        if lab is None:
            raise NotFound(f"there is no lab '{lab_id}'")
        if s.get(LabAccess, (lab_id, actor.id)):
            raise Conflict("you are already in this lab", "already_member")
        row = s.get(LabRequest, (lab_id, actor.id))
        if row is None:
            row = LabRequest(lab_id=lab_id, user_id=actor.id, requested_at=core.clock())
            s.add(row)
        row.status, row.note, row.requested_at, row.decided_by, row.decided_at = \
            "pending", note.strip()[:280], core.clock(), "", None
        audit.record(core, s, actor, "request.created", lab_id, user=actor.username)
        return _request_view(lab, row, actor.username)


def join_requests(core: Core, actor: Actor, status: str = "pending") -> list[JoinRequestView]:
    """For an admin: requests across all labs, newest first."""
    if status not in REQUEST_FILTER_STATUSES:
        raise Invalid("status must be pending, approved, rejected, or empty", "invalid_status")
    with core.db.session() as s:
        require_permission(s, actor, "lab.approve")
        query = (select(LabRequest, Lab.name, User.username)
                 .join(Lab, Lab.id == LabRequest.lab_id)
                 .join(User, User.id == LabRequest.user_id))
        if status:
            query = query.where(LabRequest.status == status)
        query = query.order_by(LabRequest.requested_at.desc())
        return [JoinRequestView(r.lab_id, name, r.user_id, username, r.status, r.note,
                                r.requested_at, r.decided_by, r.decided_at)
                for r, name, username in s.execute(query)]


def approve_request(core: Core, actor: Actor, lab_id: str, user_id: str, *,
                    slice: list[str] | None = None, permissions: dict[str, Any] | None = None) -> JoinRequestView:
    """Create the student's membership (following the lab's `student_slice_policy`) and mark approved atomically."""
    with core.db.session() as s:
        require_permission(s, actor, "lab.approve")
        req = s.scalars(
            select(LabRequest).where(LabRequest.lab_id == lab_id, LabRequest.user_id == user_id).with_for_update()
        ).one_or_none()
        lab, user = s.get(Lab, lab_id), s.get(User, user_id)
        if req is None or lab is None or user is None:
            raise NotFound("no such request")
        if req.status != "pending":
            raise Conflict(f"request was already {req.status}", "already_decided")
        if s.get(LabAccess, (lab_id, user_id)) is None:
            _join(core, s, actor, lab, user, "student", permissions or {}, slice)
        req.status, req.decided_by, req.decided_at = "approved", actor.username, core.clock()
        audit.record(core, s, actor, "request.approved", lab_id, user=user.username)
        return _request_view(lab, req, user.username)


def reject_request(core: Core, actor: Actor, lab_id: str, user_id: str) -> JoinRequestView:
    """Decline the request atomically. Grants nothing."""
    with core.db.session() as s:
        require_permission(s, actor, "lab.approve")
        req = s.scalars(
            select(LabRequest).where(LabRequest.lab_id == lab_id, LabRequest.user_id == user_id).with_for_update()
        ).one_or_none()
        lab, user = s.get(Lab, lab_id), s.get(User, user_id)
        if req is None or lab is None or user is None:
            raise NotFound("no such request")
        if req.status != "pending":
            raise Conflict(f"request was already {req.status}", "already_decided")
        req.status, req.decided_by, req.decided_at = "rejected", actor.username, core.clock()
        audit.record(core, s, actor, "request.rejected", lab_id, user=user.username)
        return _request_view(lab, req, user.username)


def _editable(s: Session, actor: Actor, lab_id: str, user_id: str) -> tuple[Lab, LabAccess, User]:
    lab = authorize(s, actor, "members.manage", lab_id).lab
    row, user = s.get(LabAccess, (lab_id, user_id)), s.get(User, user_id)
    if row is None or user is None:
        raise NotFound("no such member")
    if row.access != "student" and not has_permission(s, actor, "members.manage_staff", lab_id):
        raise Forbidden("only an administrator changes a lab's staff")
    return lab, row, user


@dataclass(frozen=True)
class HaltStats:
    stopped_sids: list[str]
    cancelled_runs: int
    cancelled_scans: int
    expired_approvals: int


def halt_member_activity(
    s: Session,
    lab_id: str,
    user_id: str,
    now: float,
    *,
    reason: str,
) -> HaltStats:
    """Atomically stop active sessions, runs, scans, and pending approvals for one user in one lab."""
    stopped_sids: list[str] = []
    sessions = s.scalars(
        select(AgentSession).where(AgentSession.lab_id == lab_id, AgentSession.owner_id == user_id).with_for_update()
    ).all()
    for sess in sessions:
        mem = dict(sess.memory or {})
        if sess.status in ("running", "waiting_user", "awaiting_approval") or mem.get("waiting_on"):
            mem["turn_gen"] = int(mem.get("turn_gen", 0)) + 1
            mem["waiting_on"] = []
            sess.memory = mem
            sess.status = "idle"
            sess.last_active_at = now
            stopped_sids.append(sess.id)
    runs = s.scalars(
        select(ToolRun).where(
            ToolRun.lab_id == lab_id,
            ToolRun.owner_id == user_id,
            ToolRun.status.in_(("queued", "awaiting_approval", "running")),
        ).with_for_update()
    ).all()
    for tr in runs:
        tr.status = "cancelled"
        tr.error = tr.error or reason
        tr.finished_at = now
    aps = s.scalars(
        select(Approval).where(
            Approval.lab_id == lab_id,
            Approval.requested_by == user_id,
            Approval.status == "pending",
        ).with_for_update()
    ).all()
    for ap in aps:
        ap.status = "expired"
        ap.decided_at = now
        ap.reason = reason
    active_scans = s.scalars(
        select(ScanRow).where(
            ScanRow.lab_id == lab_id,
            ScanRow.requested_by == user_id,
            ScanRow.status.in_(("queued", "running", "awaiting_approval")),
        ).with_for_update()
    ).all()
    for sc in active_scans:
        sc.cancel_requested = True
        if sc.status in ("queued", "awaiting_approval"):
            sc.status = "cancelled"
            sc.error = sc.error or reason
            sc.finished_at = now
    return HaltStats(stopped_sids, len(runs), len(active_scans), len(aps))


def publish_halt_events(
    core: Core,
    lab_id: str,
    stopped: list[tuple[str, str]],
    expired_approvals: int,
) -> None:
    for user_id, sid in stopped:
        events.publish(core, lab_id, "session.updated", owner=user_id, session=sid, status="idle")
    if expired_approvals:
        events.publish(core, lab_id, "approvals.changed")


def remove_member(core: Core, actor: Actor, lab_id: str, user_id: str) -> None:
    """Remove member, keep scans/findings, atomically cancel active sessions/runs & expire pending approvals."""
    now = core.clock()
    with core.db.session() as s:
        _, row, user = _editable(s, actor, lab_id, user_id)
        s.delete(row)
        stats = halt_member_activity(s, lab_id, user_id, now, reason="lab access revoked")
        s.flush()
        audit.record(
            core, s, actor, "member.removed", lab_id,
            user=user.username, access=row.access,
            cancelled_sessions=len(stats.stopped_sids),
            cancelled_runs=stats.cancelled_runs,
            cancelled_scans=stats.cancelled_scans,
            expired_approvals=stats.expired_approvals,
        )
    publish_halt_events(core, lab_id, [(user_id, sid) for sid in stats.stopped_sids], stats.expired_approvals)


def set_permissions(core: Core, actor: Actor, lab_id: str, user_id: str, values: dict[str, Any]) -> Member:
    with core.db.session() as s:
        _, row, user = _student(s, actor, lab_id, user_id)
        before = Permissions.parse(row.permissions).as_dict()
        row.permissions = Permissions.parse({**before, **values}).as_dict()
        audit.record(core, s, actor, "member.permissions", lab_id, user=user.username, **audit.changes(before, row.permissions))
        return _member(row, user)


def set_slice(
    core: Core,
    actor: Actor,
    lab_id: str,
    user_id: str,
    entries: Iterable[str],
    *,
    expected_slice: Iterable[str] | None = None,
) -> Member:
    """The part of the lab this student may touch. An empty one means read-only pending assignment."""
    now = core.clock()
    stopped: list[tuple[str, str]] = []
    expired = 0
    with core.db.session() as s:
        lab, row, user = _student(s, actor, lab_id, user_id)
        if expected_slice is not None:
            expected_norm = list(dict.fromkeys(_entry(e) for e in expected_slice))
            if list(row.slice) != expected_norm:
                raise Conflict(
                    "this student's slice was updated elsewhere; reload before saving",
                    "slice_changed",
                )
        before = list(row.slice)
        after = _slice(lab, entries)
        had_targets = Scope(lab.scope.get("in_scope", []), lab.scope.get("out_of_scope", []), before).has_effective_targets()
        has_targets = Scope(lab.scope.get("in_scope", []), lab.scope.get("out_of_scope", []), after).has_effective_targets()
        row.slice = after
        if had_targets and not has_targets:
            stats = halt_member_activity(s, lab_id, user_id, now, reason="target slice cleared")
            stopped = [(user_id, sid) for sid in stats.stopped_sids]
            expired = stats.expired_approvals
        audit.record(core, s, actor, "member.slice", lab_id, user=user.username, before=before, after=row.slice)
        member = _member(row, user)
    publish_halt_events(core, lab_id, stopped, expired)
    return member


def _student(s: Session, actor: Actor, lab_id: str, user_id: str) -> tuple[Lab, LabAccess, User]:
    lab, row, user = _editable(s, actor, lab_id, user_id)
    if row.access != "student":
        raise Invalid("only a student has permissions and a slice")
    return lab, row, user


def _slice(lab: Lab, entries: Iterable[str]) -> list[str]:
    """Inside the lab's scope; exclusions are still taken out when something is scanned (A3)."""
    entries = list(dict.fromkeys(_entry(e) for e in entries))
    inside = Scope(lab.scope.get("in_scope", []))
    for entry in entries:
        if not (decision := inside.check([entry])).allowed:
            raise Invalid(decision.reason, "outside_scope")
    return entries
