"""The recon loop stops in the three ways planning.json describes (N10)."""
from __future__ import annotations

import pytest

from autopwn.agent.recon import MAX_ROUNDS, Round, should_stop
from tests.conftest import spec

SPEC = spec("planning")


def test_the_limits_match_the_spec():
    assert MAX_ROUNDS == SPEC["max_recon_rounds"]


@pytest.mark.parametrize("case", SPEC["recon_stops"], ids=lambda c: c["name"])
def test_each_documented_stop(case):
    rounds, stop, why = [], False, ""
    for i, r in enumerate(case["rounds"], 1):
        stop, why = should_stop([*rounds, Round(r["gaps"], r["new"])])
        rounds.append(Round(r["gaps"], r["new"]))
        if i < case["stop_after"]:
            assert not stop, f"stopped early at round {i}"
    assert stop and why == case["why"] and len(rounds) == case["stop_after"]


def test_it_keeps_going_while_progress_is_made():
    assert should_stop([Round(5, 4)]) == (False, "")
    assert should_stop([Round(5, 4), Round(4, 2)]) == (False, "")
