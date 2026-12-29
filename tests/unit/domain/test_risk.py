"""Stage 7 rules. v2 took the band from the discounted score and assumed medium x internal (L1)."""
from __future__ import annotations

import pytest

from autopwn.domain import Criticality, Exposure, Finding
from autopwn.domain.risk import SEVERITY_CVSS, assess, band_of, rank, risk_score
from tests.conftest import spec

SPEC = spec("risk")


@pytest.mark.parametrize("case", SPEC["assess"], ids=lambda c: f"{c['cvss']}-{c['criticality']}-{c['exposure']}")
def test_assess(case):
    f = Finding("v1:x", "t", "10.0.0.1", cvss=case["cvss"])
    assess(f, case["criticality"] and Criticality(case["criticality"]), case["exposure"] and Exposure(case["exposure"]))
    assert (f.band, f.risk_score) == (case["band"], case["risk_score"])


@pytest.mark.parametrize(("cvss", "band"), SPEC["bands"])
def test_bands(cvss, band):
    assert band_of(cvss) == band


def test_risk_never_exceeds_cvss():
    for c in (None, *Criticality):
        for e in (None, *Exposure):
            assert risk_score(9.8, c, e) <= 9.8


def test_severity_words_land_in_their_own_band():
    assert all(band_of(score) == word for word, score in SEVERITY_CVSS.items())


def test_rank_is_highest_risk_first_and_stable():
    a, b, c = (Finding(f"v1:{n}", n, "h", cvss=s, risk_score=r) for n, s, r in (("a", 9.8, 2.0), ("b", 5.0, 5.0), ("c", 7.0, 2.0)))
    assert [f.title for f in rank([c, a, b])] == ["b", "a", "c"]
