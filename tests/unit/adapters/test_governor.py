"""Pacing per host and back-off on 429/503 (rule B1)."""
from __future__ import annotations

from datetime import UTC, datetime, timedelta
from email.utils import format_datetime

import httpx
import pytest

from autopwn.adapters.governor import Governor, retry_after_seconds
from autopwn.domain import Limits, profile_named


class FakeTime:
    def __init__(self):
        self.now = 1000.0
        self.slept: list[float] = []

    def clock(self) -> float:
        return self.now

    def sleep(self, s: float) -> None:
        self.slept.append(s)
        self.now += s


def _gov(name="balanced", rng=lambda: 0.0):
    t = FakeTime()
    return Governor(Limits(profile_named(name)), clock=t.clock, sleep=t.sleep, rng=rng), t


def test_burst_then_steady_rate():
    g, t = _gov("balanced")                       # 5 req/s, burst 10
    waits = [g.wait("app.lab") for _ in range(12)]
    assert waits[:10] == [0.0] * 10               # the burst goes straight through
    assert waits[10] == pytest.approx(0.2) and waits[11] == pytest.approx(0.2)   # then 1/rps apart


def test_hosts_are_paced_independently():
    g, _ = _gov("quiet")                          # burst 4
    for _ in range(4):
        g.wait("a.lab")
    assert g.wait("a.lab") > 0
    assert g.wait("b.lab") == 0.0


def test_tokens_refill_over_time():
    g, t = _gov("quiet")                          # 2 req/s, burst 4
    for _ in range(4):
        g.wait("a.lab")
    t.now += 10                                   # idle: bucket refills (capped at the burst)
    assert [g.wait("a.lab") for _ in range(4)] == [0.0] * 4


def test_jitter_stretches_waits_within_bounds():
    g, _ = _gov("quiet", rng=lambda: 1.0)         # maximum jitter
    for _ in range(4):
        g.wait("a.lab")
    assert g.wait("a.lab") == pytest.approx(0.5 * 1.2)    # 1/2 s + 20 %


def test_port_probes_use_the_port_rate():
    g, _ = _gov("quiet")                          # 50 probes/s, burst 50
    assert all(g.wait("a.lab", kind="port") == 0.0 for _ in range(50))
    assert g.wait("a.lab", kind="port") == pytest.approx(1 / 50)
    assert g.wait("a.lab") == 0.0                 # HTTP bucket untouched


def test_retry_after_seconds_is_honoured():
    g, _ = _gov()
    assert g.observe("a.lab", 429, {"retry-after": "7"}) == 7
    assert g.wait("a.lab") == pytest.approx(7)


def test_retry_after_http_date_and_cap():
    later = format_datetime(datetime.now(UTC) + timedelta(seconds=30), usegmt=True)
    assert 25 <= retry_after_seconds(later) <= 31
    assert retry_after_seconds("soon") is None and retry_after_seconds(None) is None
    g, _ = _gov()
    assert g.observe("a.lab", 503, {"retry-after": "86400"}) == 300      # capped at 5 minutes


def test_exponential_backoff_without_header_and_reset():
    g, _ = _gov()
    assert [g.observe("a.lab", 429) for _ in range(3)] == [2, 4, 8]
    g.observe("a.lab", 200)
    assert g.observe("a.lab", 429) == 2           # strikes cleared by a normal response


def test_backoff_also_pauses_port_probes():
    g, _ = _gov()
    g.observe("a.lab", 429, {"retry-after": "5"})
    assert g.wait("a.lab", kind="port") == pytest.approx(5)


def test_the_client_paces_observes_and_never_follows_a_redirect():
    g, t = _gov("quiet")
    replies = iter([200, 200, 200, 302, 429, 200])
    transport = httpx.MockTransport(lambda req: httpx.Response(next(replies), headers={"retry-after": "3", "location": "http://evil.example/"}))
    with g.client(transport=transport) as c:
        codes = [c.get("http://app.lab/").status_code for _ in range(6)]
    assert codes == [200, 200, 200, 302, 429, 200]
    assert t.slept[0] == pytest.approx(0.5)            # 5th request waited for a token
    assert t.slept[-1] == pytest.approx(3, abs=0.6)    # 6th honoured Retry-After
