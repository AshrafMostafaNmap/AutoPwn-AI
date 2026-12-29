from __future__ import annotations

import pytest

from autopwn.domain import FindingStatus
from autopwn.domain.finding_state import Event, InvalidTransition, apply
from tests.conftest import spec

SPEC = spec("finding_state")


def _id(case):
    return f"{case['from']}-{case['event']}"


def test_the_spec_covers_every_pair_or_it_is_refused():
    assert SPEC["states"] == [s.value for s in FindingStatus]
    known = {(c["from"], c["event"]) for k in ("allowed", "unchanged") for c in SPEC[k]}
    for status in FindingStatus:
        for event in Event:
            if (status.value, event.value) not in known:
                with pytest.raises(InvalidTransition):
                    apply(status, event, reason="r", until=1.0)


@pytest.mark.parametrize("case", SPEC["allowed"], ids=_id)
def test_allowed(case):
    t = apply(FindingStatus(case["from"]), Event(case["event"]), reason="r", until=1.0)
    assert t.after == case["to"] and t.regression is case.get("regression", False)
    if case.get("reason"):
        with pytest.raises(InvalidTransition, match="reason"):
            apply(FindingStatus(case["from"]), Event(case["event"]), reason=" ", until=1.0)
    if case.get("until"):
        with pytest.raises(InvalidTransition, match="end date"):
            apply(FindingStatus(case["from"]), Event(case["event"]), reason="r")


@pytest.mark.parametrize("case", SPEC["unchanged"], ids=_id)
def test_unchanged(case):
    assert apply(FindingStatus(case["from"]), Event(case["event"])) is None


@pytest.mark.parametrize("case", SPEC["refused"], ids=_id)
def test_refused(case):
    with pytest.raises(InvalidTransition):
        apply(FindingStatus(case["from"]), Event(case["event"]), reason="r", until=1.0)
