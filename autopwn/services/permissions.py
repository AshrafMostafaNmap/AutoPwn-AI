"""Effective permission evaluation, per-user overrides, and capability helpers (Q5, G93, Feature C)."""
from __future__ import annotations

import math
import time
from dataclasses import dataclass
from typing import Any

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from ..db.tables import Lab, LabAccess, User, UserPermissionOverride
from ..domain import RulesOfEngagement, TimeWindow, from_dict
from ..domain.scope import Scope
from . import audit
from .access import AUTONOMY_MODES, MATRIX, ROLES, Permissions, rule
from .core import Actor, Core
from .errors import Forbidden, Invalid, NotFound
from .toolcatalog import CAPABILITIES

PROTECTED_ACTIONS: frozenset[str] = frozenset({
    "permissions.manage",
    "users.manage",
    "users.reset_staff",
    "models.manage",
})
READ_ONLY_ACTIONS: frozenset[str] = frozenset({
    "results.read",
    "evidence.raw",
    "reports.read",
    "audit.read",
    "audit.verify",
    "alerts.read",
    "system.read",
    "llm.usage.read",
    "password.change_own",
})
MUTATING_ACTIONS: frozenset[str] = frozenset(MATRIX) - READ_ONLY_ACTIONS
_ACCOUNT_LEVEL_MUTATING: frozenset[str] = frozenset({"lab.request", "tokens.manage", "skills.manage_personal"})
_EMPTY_SLICE_BLOCKED_ACTIONS: frozenset[str] = MUTATING_ACTIONS - _ACCOUNT_LEVEL_MUTATING
VALID_EFFECTS: tuple[str, ...] = ("allow", "deny")
_ROLE_CEILING: dict[str, str] = {
    "admin": "all",
    "supervisor": "own",
    "viewer": "read",
    "student": "slice",
}
_WEB_CAPS: tuple[str, ...] = (
    "tools.web_crawl",
    "tools.http_craft",
    "tools.browser_inspect",
    "tools.browser_interact",
    "tools.browser_eval",
)
_RECON_TECHNIQUES: tuple[str, ...] = ("discovery", "port_scan", "vuln_scan")
_AI_BOUND_ACTIONS: tuple[str, ...] = ("agent.chat", "agent.plan_approve", "models.choose", *CAPABILITIES)


@dataclass(frozen=True)
class OverrideEntry:
    user_id: str
    action: str
    effect: str
    reason: str
    granted_by: str | None
    granted_at: float
    expires_at: float | None
    active: bool

    def as_dict(self) -> dict[str, Any]:
        return {
            "user_id": self.user_id,
            "action": self.action,
            "effect": self.effect,
            "reason": self.reason,
            "granted_by": self.granted_by,
            "granted_at": self.granted_at,
            "expires_at": self.expires_at,
            "active": self.active,
        }


@dataclass(frozen=True)
class EffectivePermissions:
    user_id: str
    role: str
    effective_role: str
    active: bool
    lab_id: str | None
    actions: dict[str, str]
    sources: dict[str, str]
    overrides: tuple[OverrideEntry, ...] = ()
    lab_locked: bool = False
    window_open: bool = True
    autonomy_mode: str = "supervised"
    auto_approve_intrusive: bool = False

    def level(self, action: str) -> str:
        return self.actions.get(action, "none")

    def allows(self, action: str) -> bool:
        return self.level(action) != "none"

    def as_dict(self) -> dict[str, Any]:
        return {
            "user_id": self.user_id,
            "role": self.role,
            "effective_role": self.effective_role,
            "active": self.active,
            "lab_id": self.lab_id,
            "effective": dict(self.actions),
            "sources": dict(self.sources),
            "overrides": [o.as_dict() for o in self.overrides],
            "lab_locked": self.lab_locked,
            "window_open": self.window_open,
            "autonomy_mode": self.autonomy_mode,
            "auto_approve_intrusive": self.auto_approve_intrusive,
        }


def _autonomy_fields(lab: Lab | None) -> tuple[str, bool]:
    if lab is None or not isinstance(lab.roe, dict):
        return "supervised", False
    mode = str(lab.roe.get("autonomy_mode") or "supervised")
    if mode not in AUTONOMY_MODES:
        mode = "supervised"
    return mode, bool(lab.roe.get("auto_approve_intrusive", False))


def _resolve_lab(s: Session, lab: Lab | str | None) -> Lab | None:
    if lab is None or isinstance(lab, Lab):
        return lab
    row = s.get(Lab, lab)
    if row is None:
        raise NotFound("no such lab")
    return row


def _inactive_result(user_id: str, role: str, lab_id: str | None) -> EffectivePermissions:
    return EffectivePermissions(
        user_id=user_id,
        role=role,
        effective_role=role,
        active=False,
        lab_id=lab_id,
        actions={action: "none" for action in MATRIX},
        sources={action: "inactive" for action in MATRIX},
    )


def _admin_result(user_id: str, lab_row: Lab | None, now: float) -> EffectivePermissions:
    mode, auto_int = _autonomy_fields(lab_row)
    window_open = from_dict(TimeWindow, lab_row.window).contains(now) if (lab_row and lab_row.window) else True
    return EffectivePermissions(
        user_id=user_id,
        role="admin",
        effective_role="admin",
        active=True,
        lab_id=lab_row.id if lab_row else None,
        actions={action: rule("admin", action) for action in MATRIX},
        sources={action: "admin" for action in MATRIX},
        lab_locked=bool(lab_row.locked) if lab_row else False,
        window_open=window_open,
        autonomy_mode=mode,
        auto_approve_intrusive=auto_int,
    )


def _load_active_overrides(s: Session, user_id: str, now: float) -> tuple[dict[str, UserPermissionOverride], tuple[OverrideEntry, ...]]:
    rows = list(s.scalars(
        select(UserPermissionOverride)
        .where(
            UserPermissionOverride.user_id == user_id,
            or_(UserPermissionOverride.expires_at.is_(None), UserPermissionOverride.expires_at > now),
        )
        .order_by(UserPermissionOverride.action)
    ).all())
    by_action = {row.action: row for row in rows if row.action in MATRIX}
    entries = tuple(
        OverrideEntry(
            user_id=r.user_id, action=r.action, effect=r.effect, reason=r.reason,
            granted_by=r.granted_by, granted_at=r.granted_at, expires_at=r.expires_at, active=True,
        )
        for r in rows
    )
    return by_action, entries


def _apply_override(role: str, action: str, base_level: str, effect: str) -> tuple[str, str]:
    if effect == "deny":
        return "none", "override_deny"
    if action in PROTECTED_ACTIONS:
        return base_level, "matrix"
    if role == "viewer" and action in MUTATING_ACTIONS:
        return "none", "matrix"
    # Role-bounded promotion only: never widens slice -> own/all or own -> all.
    if base_level == "none":
        return _ROLE_CEILING.get(role, "none"), "override_allow"
    return base_level, "override_allow"


def _apply_student_lab_bounds(
    actions: dict[str, str],
    sources: dict[str, str],
    perms: Permissions,
    roe: RulesOfEngagement,
) -> None:
    def _block(action: str, source: str) -> None:
        if actions.get(action, "none") != "none":
            actions[action] = "none"
            sources[action] = source

    if not perms.report_export:
        _block("reports.create", "lab_permissions")
    if not perms.ai:
        for act in _AI_BOUND_ACTIONS:
            _block(act, "lab_permissions")
        return
    if not any(perms.allows(t) for t in _RECON_TECHNIQUES):
        _block("tools.recon", "lab_permissions")
    elif not any(roe.allows(t) for t in _RECON_TECHNIQUES):
        _block("tools.recon", "lab_roe")
    if not perms.web:
        for cap in _WEB_CAPS:
            _block(cap, "lab_permissions")
    elif not roe.allows("web"):
        for cap in _WEB_CAPS:
            _block(cap, "lab_roe")
    if perms.validation == "off":
        _block("tools.intrusive", "lab_permissions")
    elif not roe.allows("validation"):
        _block("tools.intrusive", "lab_roe")


def _apply_empty_slice_bounds(
    actions: dict[str, str],
    sources: dict[str, str],
    lab: Lab,
    member: LabAccess,
) -> None:
    scope = Scope(
        lab.scope.get("in_scope", []),
        lab.scope.get("out_of_scope", []),
        list(member.slice),
    )
    if scope.has_effective_targets():
        return
    for action in _EMPTY_SLICE_BLOCKED_ACTIONS:
        if actions.get(action, "none") != "none":
            actions[action] = "none"
            sources[action] = "empty_slice"


def effective_permissions(
    s: Session,
    actor: Actor,
    lab: Lab | str | None = None,
    *,
    now: float | None = None,
) -> EffectivePermissions:
    """Single source of truth for effective permissions across API, services, agent, toolkit, and MCP."""
    ts = time.time() if now is None else now
    lab_row = _resolve_lab(s, lab)

    # Server CLI / pipeline actors have no row in `users`.
    if actor.kind == "system" and actor.id == "":
        role = actor.role if actor.role in ROLES else "admin"
        return _admin_result("", lab_row, ts) if role == "admin" else EffectivePermissions(
            user_id="", role=role, effective_role=role, active=True, lab_id=lab_row.id if lab_row else None,
            actions={a: rule(role, a) for a in MATRIX}, sources={a: "matrix" for a in MATRIX},
        )

    user = s.get(User, actor.id)
    if user is None or not user.active:
        return _inactive_result(actor.id, actor.role, lab_row.id if lab_row else None)

    account_role = user.role if user.role in ROLES else actor.role
    # Step 2: admin is unconditional and bypasses LabAccess lookup.
    if account_role == "admin":
        return _admin_result(user.id, lab_row, ts)

    # Step 3: lab supplied & missing LabAccess -> 404 (overrides never grant membership).
    member: LabAccess | None = None
    if lab_row is not None:
        member = s.get(LabAccess, (lab_row.id, user.id))
        if member is None:
            raise NotFound("no such lab")

    # Step 4: account role ceiling.
    if member is None:
        eff_role = account_role
    else:
        eff_role = (
            account_role
            if account_role in ("viewer", "student")
            else ("supervisor" if member.access == "owner" else member.access)
        )

    # Step 5: base matrix.
    actions = {action: rule(eff_role, action) for action in MATRIX}
    sources = {action: "matrix" for action in MATRIX}

    # Step 6: non-expired overrides.
    active_ov, entries = _load_active_overrides(s, user.id, ts)
    for action, ov in active_ov.items():
        actions[action], sources[action] = _apply_override(eff_role, action, actions[action], ov.effect)

    # Step 7: student lab_access.permissions, RoE, and effective non-empty slice (F01).
    mode, auto_int = _autonomy_fields(lab_row)
    window_open = from_dict(TimeWindow, lab_row.window).contains(ts) if (lab_row and lab_row.window) else True
    if lab_row is not None and eff_role == "student" and member is not None:
        perms = Permissions.parse(member.permissions)
        roe = from_dict(RulesOfEngagement, lab_row.roe)
        _apply_student_lab_bounds(actions, sources, perms, roe)
        _apply_empty_slice_bounds(actions, sources, lab_row, member)

    return EffectivePermissions(
        user_id=user.id,
        role=account_role,
        effective_role=eff_role,
        active=True,
        lab_id=lab_row.id if lab_row else None,
        actions=actions,
        sources=sources,
        overrides=entries,
        lab_locked=bool(lab_row.locked) if lab_row else False,
        window_open=window_open,
        autonomy_mode=mode,
        auto_approve_intrusive=auto_int,
    )


def has_permission(
    s: Session,
    actor: Actor,
    action: str,
    lab_id: str | None = None,
    *,
    now: float | None = None,
) -> bool:
    if action not in MATRIX:
        return False
    return effective_permissions(s, actor, lab_id, now=now).allows(action)


def require_permission(
    s: Session,
    actor: Actor,
    action: str,
    lab_id: str | None = None,
    *,
    now: float | None = None,
) -> EffectivePermissions:
    eff = effective_permissions(s, actor, lab_id, now=now)
    if not eff.allows(action):
        src = eff.sources.get(action)
        if src == "empty_slice":
            raise Forbidden(
                "no target slice is assigned in this lab; access is read-only until a supervisor assigns targets",
                "no_slice_assigned",
            )
        if src == "lab_permissions":
            raise Forbidden(f"your permissions in this lab do not allow this ({action})", "not_permitted")
        raise Forbidden(f"your role does not allow this ({action})", "forbidden")
    return eff


def permitted_capabilities(
    s: Session,
    actor: Actor,
    lab_id: str | None = None,
    *,
    now: float | None = None,
) -> set[str]:
    """Derive permitted `tools.*` capabilities strictly from `effective_permissions()`."""
    eff = effective_permissions(s, actor, lab_id, now=now)
    return {cap for cap in CAPABILITIES if eff.allows(cap)}


def _validate_override_target(s: Session, user_id: str, action: str, effect: str | None = None) -> User:
    if action not in MATRIX:
        raise Invalid(f"unknown action '{action}'", "invalid_action")
    user = s.get(User, user_id)
    if user is None:
        raise NotFound("no such user")
    if user.role == "admin":
        raise Invalid("cannot modify permission overrides on an admin account", "admin_immutable")
    if effect is not None:
        if effect not in VALID_EFFECTS:
            raise Invalid("effect must be 'allow' or 'deny'", "invalid_effect")
        if effect == "allow" and action in PROTECTED_ACTIONS:
            raise Invalid(f"'{action}' is a protected action and cannot be granted via override", "protected_action")
        if effect == "allow" and user.role == "viewer" and action in MUTATING_ACTIONS:
            raise Invalid(f"viewer accounts are strictly read-only and cannot be granted '{action}'", "viewer_read_only")
    return user


def _build_user_permissions_payload(s: Session, target: User, lab_id: str | None, now: float) -> dict[str, Any]:
    target_actor = Actor(target.id, target.username, target.role, target.display_name)
    eff = effective_permissions(s, target_actor, lab_id, now=now)
    all_rows = list(s.scalars(
        select(UserPermissionOverride)
        .where(UserPermissionOverride.user_id == target.id)
        .order_by(UserPermissionOverride.action)
    ).all())
    overrides = [
        {
            "user_id": r.user_id,
            "action": r.action,
            "effect": r.effect,
            "reason": r.reason,
            "granted_by": r.granted_by,
            "granted_at": r.granted_at,
            "expires_at": r.expires_at,
            "active": r.expires_at is None or r.expires_at > now,
        }
        for r in all_rows
    ]
    return {
        **eff.as_dict(),
        "overrides": overrides,
    }


def list_user_permissions(core: Core, actor: Actor, user_id: str, *, lab_id: str | None = None) -> dict[str, Any]:
    with core.db.session() as s:
        if user_id != actor.id:
            require_permission(s, actor, "permissions.manage")
        target = s.get(User, user_id)
        if target is None:
            raise NotFound("no such user")
        return _build_user_permissions_payload(s, target, lab_id, core.clock())


def set_user_permission(
    core: Core,
    actor: Actor,
    user_id: str,
    action: str,
    *,
    effect: str,
    reason: str = "",
    expires_at: float | None = None,
) -> dict[str, Any]:
    now = core.clock()
    if expires_at is not None and (isinstance(expires_at, bool) or not math.isfinite(expires_at)):
        raise Invalid("expires_at must be a finite timestamp or null", "invalid_expiry")
    with core.db.session() as s:
        require_permission(s, actor, "permissions.manage")
        target = _validate_override_target(s, user_id, action, effect)
        row = s.get(UserPermissionOverride, (user_id, action))
        clean_reason = reason.strip()[:280]
        if row is None:
            row = UserPermissionOverride(
                user_id=user_id,
                action=action,
                effect=effect,
                reason=clean_reason,
                granted_by=actor.id or None,
                granted_at=now,
                expires_at=float(expires_at) if expires_at is not None else None,
            )
            s.add(row)
        else:
            row.effect = effect
            row.reason = clean_reason
            row.granted_by = actor.id or None
            row.granted_at = now
            row.expires_at = float(expires_at) if expires_at is not None else None
        s.flush()
        audit.record(
            core, s, actor, "user.permission_set",
            user=target.username, target_user_id=user_id, permission=action, effect=effect,
            reason=clean_reason, expires_at=row.expires_at,
        )
        return _build_user_permissions_payload(s, target, None, now)


def clear_user_permission(core: Core, actor: Actor, user_id: str, action: str) -> dict[str, Any]:
    now = core.clock()
    with core.db.session() as s:
        require_permission(s, actor, "permissions.manage")
        target = _validate_override_target(s, user_id, action)
        row = s.get(UserPermissionOverride, (user_id, action))
        if row is not None:
            s.delete(row)
            s.flush()
            audit.record(core, s, actor, "user.permission_cleared", user=target.username, target_user_id=user_id, permission=action)
        return _build_user_permissions_payload(s, target, None, now)


def my_permissions(core: Core, actor: Actor, *, lab_id: str | None = None) -> dict[str, Any]:
    with core.db.session() as s:
        target = s.get(User, actor.id)
        if target is None:
            raise NotFound("no such user")
        return _build_user_permissions_payload(s, target, lab_id, core.clock())
