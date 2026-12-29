"""Domain types: ported from v2 tests/core/test_models.py and test_timeouts.py, adapted to v3."""
from __future__ import annotations

from datetime import datetime
from zoneinfo import ZoneInfo

import pytest

from autopwn.domain import (
    PROFILES,
    Asset,
    Criticality,
    Exposure,
    Finding,
    FindingStatus,
    Limits,
    Observation,
    RulesOfEngagement,
    RunStatus,
    Scan,
    Service,
    StageRun,
    TimeWindow,
    from_dict,
    profile_named,
    to_dict,
)
from autopwn.domain.rate import parse_timeouts


def _ts(day, hh, mm, tz="Africa/Cairo"):
    return datetime(2026, 12, day, hh, mm, tzinfo=ZoneInfo(tz)).timestamp()


@pytest.mark.parametrize("obj", [
    Asset("10.10.0.20", hostnames=["db.lab"], sources=["arp", "icmp"]),
    Service("10.10.0.20", 3306, name="mysql", product="MySQL", version="5.5.62", cpe=["cpe:/a:mysql:mysql:5.5.62"]),
    Observation("nuclei", "git-config", "Git config", address="10.10.0.30", port=80, cve=["CVE-2020-1"], data={"m": 1}),
    Finding("v1:ab", "Git config", "10.10.0.30", status=FindingStatus.VALIDATED,
            observations=[Observation("nuclei", "git-config", "Git config")]),
    Scan("s1", targets=["10.10.0.0/25"], stages=[StageRun("discovery", RunStatus.COMPLETED, adapters={"nmap": "completed"})]),
    RulesOfEngagement(rate="quiet"),
    TimeWindow([0, 1], tz="Africa/Cairo"),
])
def test_records_round_trip(obj):
    assert from_dict(type(obj), to_dict(obj)) == obj


def test_unknown_keys_are_ignored_and_enums_rebuilt():
    s = from_dict(StageRun, {"stage": "discovery", "status": "partial", "from_the_future": 1})
    assert s.status is RunStatus.PARTIAL and s.status.finished
    assert not RunStatus.RUNNING.finished and not RunStatus.AWAITING_APPROVAL.finished


def test_weights_match_the_documented_scales():
    assert [c.weight for c in Criticality] == [0.4, 0.7, 1.0]
    assert [e.weight for e in Exposure] == [0.4, 0.7, 1.0]


def test_time_windows():
    w = TimeWindow([0, 1, 2, 3, 4], "09:00", "17:00", "Africa/Cairo")
    assert w.contains(_ts(2, 10, 0))                    # Wednesday
    assert not w.contains(_ts(2, 17, 0))                # the end is not included
    assert not w.contains(_ts(5, 10, 0))                # Saturday


def test_a_window_may_run_past_midnight():
    w = TimeWindow([4], "22:00", "06:00", "Africa/Cairo")       # Friday night
    assert w.contains(_ts(4, 23, 0)) and w.contains(_ts(5, 5, 59))
    assert not w.contains(_ts(5, 6, 0)) and not w.contains(_ts(5, 23, 0)) and not w.contains(_ts(4, 5, 0))


def test_window_and_rules_problems_are_reported():
    assert TimeWindow().problems() == [] and RulesOfEngagement().problems() == []
    bad = TimeWindow([7], "9:00", "25:00", "Mars/Base").problems()
    assert len(bad) == 4
    assert RulesOfEngagement(allowed=["dos"], rate="warp").problems() == ["unknown technique 'dos'", "unknown rate profile 'warp'"]


def test_rules_cap_the_rate_profile():
    roe = RulesOfEngagement(allowed=["discovery"], rate="balanced")
    assert roe.allows("discovery") and not roe.allows("validation")
    assert roe.allows_rate("quiet") and roe.allows_rate("balanced") and not roe.allows_rate("aggressive")


def test_quiet_stretches_scanner_runs_only():
    balanced, quiet = Limits(PROFILES["balanced"]), Limits(PROFILES["quiet"])
    assert balanced.timeout("nuclei") == 900 and quiet.timeout("nuclei") == 1800
    assert quiet.timeout("http") == balanced.timeout("http") == 15


def test_overrides_are_exact():
    overrides, problems = parse_timeouts("nuclei=60, http=5")
    limits = Limits(PROFILES["quiet"], tuple(overrides.items()))
    assert problems == [] and limits.timeout("nuclei") == 60 and limits.timeout("http") == 5
    assert limits.sized_timeout("nuclei", hosts=50, requests_per_host=9000) == 60


@pytest.mark.parametrize(("text", "problem"), [
    ("nucleii=10", "unknown timeout"), ("nuclei=soon", "not a number"), ("nuclei=0", "between 0"), ("nuclei=1e9", "between 0"),
])
def test_bad_overrides_are_dropped(text, problem):
    kept, problems = parse_timeouts(text)
    assert kept == {} and problem in problems[0]


def test_sized_timeout_stays_between_default_and_ceiling():
    limits = Limits(PROFILES["balanced"])
    assert limits.sized_timeout("nuclei", hosts=1, requests_per_host=10) == 900
    assert limits.sized_timeout("nuclei", hosts=1, requests_per_host=5000) == 1620
    assert limits.sized_timeout("nuclei", hosts=200, requests_per_host=5000) == 7200


def test_scanner_flags_follow_the_profile():
    limits = Limits(profile_named("balanced"))
    assert limits.scanner_flags("nmap") == ["-T3", "--max-rate", "200"]
    assert limits.scanner_flags("nuclei", hosts=5) == ["-rl", "25", "-bs", "5", "-c", "6"]
    with pytest.raises(ValueError, match="unknown rate profile"):
        profile_named("warp")


def test_raw_hash_ignores_when_it_was_seen():
    a = Observation("nse", "ftp-anon", "FTP", address="10.0.0.1", seen_at=1.0)
    b = Observation("nse", "ftp-anon", "FTP", address="10.0.0.1", seen_at=2.0, evidence=["ff"])
    assert a.raw_hash == b.raw_hash != Observation("nse", "ftp-anon", "FTP", address="10.0.0.2").raw_hash
