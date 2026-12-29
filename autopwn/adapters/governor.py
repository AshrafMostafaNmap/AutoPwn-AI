"""Pacing of the requests we send ourselves (safe checks). External scanners get the same limits
as command-line flags instead.

Each host has a token bucket per kind of request. A 429 or 503 pauses the host: for as long as
Retry-After says, or for a time that doubles with every strike.
"""
from __future__ import annotations

import random
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from email.utils import parsedate_to_datetime

import httpx

from ..domain.rate import Limits

BACKOFF_STATUSES = frozenset({429, 503})
MAX_RETRY_AFTER = 300.0
MAX_BACKOFF = 60.0


def retry_after_seconds(value: str | None, *, now: float | None = None) -> float | None:
    """A Retry-After header: seconds or an HTTP date. None when absent or unreadable."""
    text = (value or "").strip()
    if text.isdigit():
        return float(text)
    try:
        when = parsedate_to_datetime(text)
    except (TypeError, ValueError):
        return None
    return max(0.0, when.timestamp() - (time.time() if now is None else now))


@dataclass
class _Bucket:
    tokens: float
    stamp: float
    blocked_until: float = 0.0
    strikes: int = 0


class Governor:
    """Thread-safe pacing for one scan."""

    def __init__(self, limits: Limits | None = None, *, clock: Callable[[], float] = time.monotonic,
                 sleep: Callable[[float], None] = time.sleep, rng: Callable[[], float] = random.random):
        self.limits = limits or Limits()
        self._clock, self._sleep, self._rng = clock, sleep, rng
        self._lock = threading.Lock()
        self._buckets: dict[tuple[str, str], _Bucket] = {}

    def timeout(self, name: str) -> float:
        return self.limits.timeout(name)

    def _bucket(self, kind: str, host: str, now: float, burst: float) -> _Bucket:
        return self._buckets.setdefault((kind, host), _Bucket(tokens=burst, stamp=now))

    def wait(self, host: str, *, kind: str = "http") -> float:
        """Block until one more request to `host` is allowed. Returns the seconds slept."""
        host, profile = host.lower(), self.limits.profile
        rate, burst = (profile.port_rate, profile.port_rate) if kind == "port" else (profile.rps, profile.burst)
        with self._lock:
            now = self._clock()
            b = self._bucket(kind, host, now, burst)
            b.tokens = min(burst, b.tokens + (now - b.stamp) * rate) - 1.0
            b.stamp = now
            delay = -b.tokens / rate if b.tokens < 0 else 0.0
            if (paused := self._buckets.get(("http", host))) is not None:      # a pause holds every kind of request
                delay = max(delay, paused.blocked_until - now)
        if delay <= 0:
            return 0.0
        delay *= 1.0 + profile.jitter * self._rng()
        self._sleep(delay)
        return delay

    def observe(self, host: str, status: int, headers: Mapping[str, str] | None = None) -> float:
        """Record a response. Returns the pause it caused, 0 when there is none."""
        with self._lock:
            now = self._clock()
            b = self._bucket("http", host.lower(), now, self.limits.profile.burst)
            if status not in BACKOFF_STATUSES:
                b.strikes = 0 if status < 500 else b.strikes
                return 0.0
            b.strikes += 1
            asked = retry_after_seconds((headers or {}).get("retry-after"))
            pause = min(MAX_BACKOFF, 2.0 ** b.strikes) if asked is None else min(MAX_RETRY_AFTER, asked)
            b.blocked_until = max(b.blocked_until, now + pause)
            return pause

    def client(self, **kwargs) -> httpx.Client:
        """An HTTP client paced by this governor. Defaults to no redirects unless routed through the proxy."""
        def before(request: httpx.Request) -> None:
            self.wait(request.url.host)

        def after(response: httpx.Response) -> None:
            self.observe(response.request.url.host, response.status_code, response.headers)
        follow = kwargs.pop("follow_redirects", False)
        return httpx.Client(event_hooks={"request": [before], "response": [after]}, timeout=self.timeout("http"),
                            follow_redirects=follow, trust_env=False, **kwargs)
