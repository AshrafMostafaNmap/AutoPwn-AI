"""The finding state machine (docs/architecture/02-data.md section 5).

A state changes only through an event. Seeing a finding again never lowers it, and never
reopens what a person decided (D1).
"""
from __future__ import annotations

import enum
from dataclasses import dataclass

from .findings import FindingStatus as S


class Event(enum.StrEnum):
    OBSERVED = "observed"
    NOT_OBSERVED = "not_observed"               # the same scanner completed on the same host and port without it
    VALIDATED = "validated"
    MARK_FALSE_POSITIVE = "mark_false_positive"
    ACCEPT_RISK = "accept_risk"
    ACCEPTANCE_EXPIRED = "acceptance_expired"
    SIGN_OFF = "sign_off"


class InvalidTransition(ValueError):
    """The event makes no sense in this state, or lacks what it needs."""


@dataclass(frozen=True)
class Transition:
    before: S
    after: S
    event: Event

    @property
    def regression(self) -> bool:
        return self.before is S.FIXED and self.after is S.DETECTED


_MOVES: dict[tuple[S, Event], S] = {
    (S.DETECTED, Event.VALIDATED): S.VALIDATED,
    (S.DETECTED, Event.MARK_FALSE_POSITIVE): S.FALSE_POSITIVE,
    (S.DETECTED, Event.ACCEPT_RISK): S.RISK_ACCEPTED,
    (S.DETECTED, Event.NOT_OBSERVED): S.NOT_OBSERVED,
    (S.VALIDATED, Event.NOT_OBSERVED): S.NOT_OBSERVED,
    (S.VALIDATED, Event.SIGN_OFF): S.FIXED,
    (S.NOT_OBSERVED, Event.OBSERVED): S.DETECTED,
    (S.NOT_OBSERVED, Event.SIGN_OFF): S.FIXED,
    (S.FIXED, Event.OBSERVED): S.DETECTED,
    (S.RISK_ACCEPTED, Event.ACCEPTANCE_EXPIRED): S.DETECTED,
}
NEEDS_REASON = frozenset({Event.MARK_FALSE_POSITIVE, Event.ACCEPT_RISK})


def apply(status: S, event: Event, *, reason: str = "", until: float | None = None) -> Transition | None:
    """The transition an event causes, or None when the state simply stays as it is."""
    after = _MOVES.get((status, event))
    if after is None:
        if event in (Event.OBSERVED, Event.NOT_OBSERVED) or (event is Event.VALIDATED and status is S.VALIDATED):
            return None
        raise InvalidTransition(f"a finding that is {status.value.replace('_', ' ')} cannot be changed by '{event.value}'")
    if event in NEEDS_REASON and not reason.strip():
        raise InvalidTransition("a reason is required")
    if event is Event.ACCEPT_RISK and until is None:
        raise InvalidTransition("an accepted risk needs an end date")
    return Transition(status, after, event)
