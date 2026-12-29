"""Distributed Redis locks with safe Lua compare-and-delete and local RLock fallback."""
from __future__ import annotations

import contextlib
import logging
import random
import secrets
import threading
import time
from collections.abc import Iterator
from typing import Any

from .errors import Conflict

log = logging.getLogger(__name__)

_RELEASE_LUA = """
if redis.call("GET", KEYS[1]) == ARGV[1] then
    return redis.call("DEL", KEYS[1])
end
return 0
"""

_LOCAL_GUARD = threading.Lock()
_LOCAL_LOCKS: dict[str, threading.RLock] = {}


def local_lock(key: str) -> threading.RLock:
    """Return a stable per-key intra-process RLock."""
    with _LOCAL_GUARD:
        lock = _LOCAL_LOCKS.get(key)
        if lock is None:
            lock = threading.RLock()
            _LOCAL_LOCKS[key] = lock
        return lock


def _release_redis(redis: Any, key: str, token: str) -> None:
    try:
        redis.eval(_RELEASE_LUA, 1, key, token)
    except Exception as exc:
        if "unknown command" in str(exc).lower() and type(redis).__module__.startswith("fakeredis"):
            # fakeredis without optional `lupa` cannot execute Lua EVAL; keep compare-and-delete atomic in-process.
            with local_lock(f"__cas__:{key}"):
                cur = redis.get(key)
                if cur == token or cur == token.encode("utf-8"):
                    redis.delete(key)
            return
        log.warning("failed to release lock %s (%s)", key, type(exc).__name__)


@contextlib.contextmanager
def distributed_lock(
    redis: Any | None,
    key: str,
    *,
    ttl_ms: int = 10_000,
    wait_s: float = 5.0,
) -> Iterator[None]:
    """Acquire a cross-process Redis lock (or intra-process RLock when `redis is None`)."""
    if ttl_ms <= 0:
        raise ValueError("ttl_ms must be positive")
    if redis is None:
        lock = local_lock(key)
        if not lock.acquire(timeout=max(0.0, wait_s)):
            raise Conflict("resource busy", "lock_timeout")
        try:
            yield
        finally:
            lock.release()
        return

    token = secrets.token_hex(16)
    deadline = time.monotonic() + max(0.0, wait_s)
    delay = 0.020
    acquired = False
    while True:
        if redis.set(key, token, nx=True, px=ttl_ms):
            acquired = True
            break
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise Conflict("resource busy", "lock_timeout")
        sleep_for = min(remaining, random.uniform(delay * 0.5, delay))
        time.sleep(sleep_for)
        delay = min(delay * 2.0, 0.100)
    try:
        yield
    finally:
        if acquired:
            _release_redis(redis, key, token)
