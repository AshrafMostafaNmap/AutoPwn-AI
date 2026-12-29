"""The one gate in front of every target (docs/architecture/01-system.md section 4).

The checks run in order and the first one that fails decides: active user, open lab, recorded
authorization, role and permissions, testing window, scope. Pipeline scans, the agent's tools,
schedules and the proxy all ask here.
"""
from __future__ import annotations

import socket
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field

from sqlalchemy.orm import Session

from ..db.tables import User
from ..domain import TECHNIQUES, TimeWindow, from_dict
from ..domain.scope import InvalidTarget, network, target_host
from .access import Access, authorize
from .core import Actor
from .errors import Forbidden, ServiceError

MAX_TARGETS = 64
Resolver = Callable[[str], list[str]]


def dns(name: str) -> list[str]:
    try:
        return sorted({info[4][0] for info in socket.getaddrinfo(name, None, proto=socket.IPPROTO_TCP)})
    except OSError:
        return []


@dataclass(frozen=True)
class Decision:
    allowed: bool
    code: str = ""
    reason: str = ""
    access: Access | None = None
    resolved: dict[str, list[str]] = field(default_factory=dict)        # as requested -> addresses, resolved once (R1)

    @property
    def addresses(self) -> list[str]:
        return list(dict.fromkeys(a for found in self.resolved.values() for a in found))

    def error(self) -> ServiceError:
        return Forbidden(self.reason, self.code)


def resolve(targets: Iterable[str], hosts: dict[str, str], resolver: Resolver = dns) -> dict[str, list[str]]:
    """Each requested target with its addresses: the lab's own hosts table first, then DNS (G26)."""
    names = {name.lower(): address for name, address in hosts.items()}
    resolved = {}
    for target in dict.fromkeys(t.strip() for t in targets):
        host = target_host(target)
        if network(host) is not None:
            resolved[target] = [host]
        else:
            resolved[target] = [names[host.lower()]] if host.lower() in names else resolver(host)
    return resolved


def check(s: Session, actor: Actor, lab_id: str, techniques: Iterable[str], targets: Iterable[str], *,
          action: str = "scans.start", resolver: Resolver = dns, now: float | None = None,
          resolved: dict[str, list[str]] | None = None) -> Decision:
    """May this user use these techniques on these targets, now? Raises NotFound for a lab that is not theirs."""
    user = s.get(User, actor.id)
    if user is None or not user.active:
        return Decision(False, "inactive", "the account is not active")
    access = authorize(s, actor, action, lab_id)
    if refusal := _refusal(access, list(techniques), time.time() if now is None else now):
        return Decision(False, *refusal, access)
    targets = list(targets)
    if not 0 < len(targets) <= MAX_TARGETS:
        return Decision(False, "invalid_target", f"name 1 to {MAX_TARGETS} targets", access)
    try:
        resolved = resolved if resolved is not None else resolve(targets, access.lab.hosts, resolver)   # R1: resolve once
    except InvalidTarget as e:
        return Decision(False, "invalid_target", str(e), access)
    for target, addresses in resolved.items():
        if not addresses:
            return Decision(False, "unknown_host", f"{target} has no address (add it to the lab's hosts)", access, resolved)
        pieces = [p for a in addresses for p in access.scope.around_exclusions(a)]
        decision = access.scope.check(pieces or addresses)
        if not decision.allowed:
            return Decision(False, "out_of_scope", decision.reason, access, resolved)
    return Decision(True, access=access, resolved=resolved)


def _refusal(access: Access, techniques: list[str], now: float) -> tuple[str, str] | None:
    lab = access.lab
    if lab.locked:
        return "lab_locked", "the lab is locked"
    if not lab.authorization:
        return "no_authorization", "the lab has no recorded authorization to test"
    if unknown := [t for t in techniques if t not in TECHNIQUES]:
        return "invalid_technique", f"unknown technique '{unknown[0]}'"
    for technique in techniques:
        if not access.roe.allows(technique):
            return "not_allowed", f"{technique} is not allowed by the lab's rules of engagement"
        if access.permissions and not access.permissions.allows(technique):
            return "not_permitted", f"your permissions in this lab do not include {technique}"
    if lab.window and not from_dict(TimeWindow, lab.window).contains(now):
        return "window_closed", "testing is not allowed at this time"
    return None


def should_auto_approve(access: Access, klass: str) -> bool:
    """True only in `cyber_range_auto` labs for non-viewer callers after policy & scope checks pass."""
    if access.role == "viewer" or access.autonomy_mode != "cyber_range_auto":
        return False
    value = str(getattr(klass, "value", klass))
    if value in ("read", "session", "explore", "touch"):
        return True
    if value == "intrusive":
        return bool(access.auto_approve_intrusive)
    return False
