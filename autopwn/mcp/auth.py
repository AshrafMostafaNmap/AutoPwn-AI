"""Personal Access Token (PAT) ASGI authentication middleware for the MCP server (T13.2).

Every HTTP request to `/mcp` must present `Authorization: Bearer apt_...`. The token is verified
against `api_tokens` through `services.tokens.verify()`, rejecting revoked tokens, inactive users,
`must_change` accounts, and viewers before any MCP handler runs. The verified `Actor` is bound to a
per-request `ContextVar` and always reset in `finally` so concurrent coroutines never bleed identity.
"""
from __future__ import annotations

import asyncio
import json
import logging
import threading
import uuid
from collections import OrderedDict, deque
from contextvars import ContextVar
from dataclasses import dataclass
from typing import Any

from ..services import audit, permissions, tokens
from ..services.core import Actor, Core
from ..services.errors import Forbidden, NotSignedIn

log = logging.getLogger(__name__)
_ACTOR: ContextVar[Actor | None] = ContextVar("autopwn_mcp_actor", default=None)
_RATE_WINDOW_S = 60.0
_RATE_WINDOW_MS = 60_000
_RATE_TTL_MS = 120_000
_MAX_RATE_IPS = 4096
_AUDIT_MILESTONES = frozenset({1, 5, 10})
_AUDIT_IP_COOLDOWN_S = 60.0
_AUDIT_GLOBAL_CAP = 20
_INDEX_KEY = "autopwn:mcp:authfail:__ips__"
_OVERFLOW_KEY = "autopwn:mcp:authfail:__overflow__"

_RECORD_LUA = """
local t = redis.call('TIME')
local now_ms = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)
local window_ms = tonumber(ARGV[1])
local ttl_ms = tonumber(ARGV[2])
local max_ips = tonumber(ARGV[3])
local ip = ARGV[4]
local member = now_ms .. ':' .. ARGV[5]
local cutoff = now_ms - window_ms

redis.call('ZREMRANGEBYSCORE', KEYS[2], '-inf', cutoff)
local existing = redis.call('ZSCORE', KEYS[2], ip)
if not existing and redis.call('ZCARD', KEYS[2]) >= max_ips then
    redis.call('ZREMRANGEBYSCORE', KEYS[3], '-inf', cutoff)
    redis.call('ZADD', KEYS[3], now_ms, member)
    redis.call('PEXPIRE', KEYS[3], ttl_ms)
    return redis.call('ZCARD', KEYS[3])
end

redis.call('ZADD', KEYS[2], now_ms, ip)
redis.call('PEXPIRE', KEYS[2], ttl_ms)
redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', cutoff)
redis.call('ZADD', KEYS[1], now_ms, member)
redis.call('PEXPIRE', KEYS[1], ttl_ms)
return redis.call('ZCARD', KEYS[1])
"""

_COUNT_LUA = """
local t = redis.call('TIME')
local now_ms = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)
local cutoff = now_ms - tonumber(ARGV[1])
redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', cutoff)
return redis.call('ZCARD', KEYS[1])
"""


def _is_fakeredis_no_lua(redis: Any, exc: Exception) -> bool:
    return "unknown command" in str(exc).lower() and type(redis).__module__.startswith("fakeredis")


def current_actor() -> Actor | None:
    """Return the verified Actor for the current MCP request, or None outside a request."""
    return _ACTOR.get()


def require_actor() -> Actor:
    actor = _ACTOR.get()
    if actor is None:
        raise NotSignedIn("authentication required", "not_signed_in")
    return actor


async def _send_json(send: Any, status: int, body: dict[str, Any], *, extra_headers: list[tuple[bytes, bytes]] | None = None) -> None:
    raw = json.dumps(body, ensure_ascii=False).encode("utf-8")
    headers = [
        (b"content-type", b"application/json"),
        (b"content-length", str(len(raw)).encode("ascii")),
        *(extra_headers or []),
    ]
    await send({"type": "http.response.start", "status": status, "headers": headers})
    await send({"type": "http.response.body", "body": raw})


def _extract_bearer(headers: list[tuple[bytes, bytes]]) -> str:
    for k, v in headers:
        if k.lower() == b"authorization":
            scheme, _, value = v.decode("latin-1").strip().partition(" ")
            return value.strip() if scheme.lower() == "bearer" else ""
    return ""


def _safe_token_prefix(token_val: str) -> str:
    return token_val[:8] if token_val.startswith("apt_") and len(token_val) > 12 else ""


class _AuthRateLimiter:
    """Per-IP sliding-window failed-PAT limiter (atomic Redis Lua ZSET with true-LRU memory fallback)."""

    def __init__(self, core: Core, *, max_ips: int = _MAX_RATE_IPS):
        self._core = core
        self._max_ips = max(1, int(max_ips))
        self._lock = threading.Lock()
        self._windows: OrderedDict[str, deque[float]] = OrderedDict()

    def _limit(self) -> int:
        return max(1, int(getattr(self._core.settings, "mcp_auth_per_minute", 30)))

    def is_limited(self, ip: str) -> bool:
        key_ip = ip or "unknown"
        limit = self._limit()
        redis = self._core.redis
        if redis is not None:
            rkey = f"autopwn:mcp:authfail:{key_ip}"
            try:
                count = int(redis.eval(_COUNT_LUA, 1, rkey, _RATE_WINDOW_MS))
                return count >= limit
            except Exception as exc:
                if _is_fakeredis_no_lua(redis, exc):
                    return self._count_zset_fallback(redis, rkey) >= limit
        return self._memory_count(key_ip) >= limit

    def record_failure(self, ip: str) -> None:
        key_ip = ip or "unknown"
        redis = self._core.redis
        if redis is not None:
            rkey = f"autopwn:mcp:authfail:{key_ip}"
            nonce = uuid.uuid4().hex
            try:
                redis.eval(
                    _RECORD_LUA, 3, rkey, _INDEX_KEY, _OVERFLOW_KEY,
                    _RATE_WINDOW_MS, _RATE_TTL_MS, self._max_ips, key_ip, nonce,
                )
                return
            except Exception as exc:
                if _is_fakeredis_no_lua(redis, exc):
                    self._record_zset_fallback(redis, rkey, key_ip, nonce)
                    return
        now = self._core.clock()
        with self._lock:
            dq = self._windows.get(key_ip)
            if dq is None:
                while len(self._windows) >= self._max_ips:
                    self._windows.popitem(last=False)
                dq = deque()
                self._windows[key_ip] = dq
            else:
                self._windows.move_to_end(key_ip)
            cutoff = now - _RATE_WINDOW_S
            while dq and dq[0] <= cutoff:
                dq.popleft()
            dq.append(now)

    def _count_zset_fallback(self, redis: Any, rkey: str) -> int:
        with self._lock:
            sec, usec = redis.time()
            now_ms = int(sec) * 1000 + int(usec) // 1000
            redis.zremrangebyscore(rkey, "-inf", now_ms - _RATE_WINDOW_MS)
            return int(redis.zcard(rkey))

    def _record_zset_fallback(self, redis: Any, rkey: str, key_ip: str, nonce: str) -> None:
        with self._lock:
            sec, usec = redis.time()
            now_ms = int(sec) * 1000 + int(usec) // 1000
            cutoff = now_ms - _RATE_WINDOW_MS
            member = f"{now_ms}:{nonce}"
            redis.zremrangebyscore(_INDEX_KEY, "-inf", cutoff)
            if redis.zscore(_INDEX_KEY, key_ip) is None and int(redis.zcard(_INDEX_KEY)) >= self._max_ips:
                redis.zremrangebyscore(_OVERFLOW_KEY, "-inf", cutoff)
                redis.zadd(_OVERFLOW_KEY, {member: now_ms})
                redis.pexpire(_OVERFLOW_KEY, _RATE_TTL_MS)
                return
            redis.zadd(_INDEX_KEY, {key_ip: now_ms})
            redis.pexpire(_INDEX_KEY, _RATE_TTL_MS)
            redis.zremrangebyscore(rkey, "-inf", cutoff)
            redis.zadd(rkey, {member: now_ms})
            redis.pexpire(rkey, _RATE_TTL_MS)

    def _memory_count(self, key_ip: str) -> int:
        now = self._core.clock()
        with self._lock:
            dq = self._windows.get(key_ip)
            if dq is None:
                return 0
            self._windows.move_to_end(key_ip)
            cutoff = now - _RATE_WINDOW_S
            while dq and dq[0] <= cutoff:
                dq.popleft()
            return len(dq)


@dataclass
class _AuditIpState:
    count: int = 0
    last_logged_at: float = 0.0
    suppressed: int = 0
    last_seen: float = 0.0


class _AuthAuditThrottler:
    """Throttles mcp.auth_failed audit writes (#1, #5, #10, <=1/60s/IP, <=20/min globally)."""

    def __init__(self, *, max_ips: int = _MAX_RATE_IPS):
        self._max_ips = max(1, int(max_ips))
        self._lock = threading.Lock()
        self._ips: OrderedDict[str, _AuditIpState] = OrderedDict()
        self._global_start = 0.0
        self._global_logged = 0
        self._global_suppressed = 0
        self._global_carry = 0

    def should_record(self, ip: str, now: float) -> tuple[bool, int]:
        key_ip = ip or "unknown"
        with self._lock:
            if self._global_start == 0.0 or (now - self._global_start) >= _AUDIT_IP_COOLDOWN_S:
                self._global_carry += self._global_suppressed
                self._global_start = now
                self._global_logged = 0
                self._global_suppressed = 0
            st = self._ips.get(key_ip)
            if st is None:
                while len(self._ips) >= self._max_ips:
                    self._ips.popitem(last=False)
                st = _AuditIpState()
                self._ips[key_ip] = st
            else:
                self._ips.move_to_end(key_ip)
            st.count += 1
            st.last_seen = now
            per_ip_due = st.count in _AUDIT_MILESTONES or (now - st.last_logged_at) >= _AUDIT_IP_COOLDOWN_S
            if not per_ip_due:
                st.suppressed += 1
                return False, 0
            if self._global_logged >= _AUDIT_GLOBAL_CAP:
                self._global_suppressed += 1
                return False, 0
            suppressed = st.suppressed + self._global_carry
            st.suppressed = 0
            self._global_carry = 0
            st.last_logged_at = now
            self._global_logged += 1
            return True, suppressed


_DEFAULT_AUDIT_THROTTLER = _AuthAuditThrottler()


def _record_auth_failure(
    core: Core, ip: str, reason: str, token_val: str,
    throttler: _AuthAuditThrottler | None = None,
) -> None:
    guard = throttler or _DEFAULT_AUDIT_THROTTLER
    allow, suppressed = guard.should_record(ip, core.clock())
    if not allow:
        return
    try:
        extra: dict[str, Any] = {"reason": reason, "token_prefix": _safe_token_prefix(token_val)}
        if suppressed:
            extra["suppressed_count"] = suppressed
        with core.db.session() as s:
            audit.record(
                core, s, Actor("", "mcp", "", kind="system", ip=ip),
                "mcp.auth_failed", None,
                **extra,
            )
    except Exception:
        log.warning("failed to record mcp.auth_failed audit event", exc_info=True)


def _may_use_mcp(core: Core, actor: Actor) -> bool:
    with core.db.session() as s:
        eff = permissions.effective_permissions(s, actor)
    return eff.active and eff.allows("tokens.manage")


class PatAuthMiddleware:
    """ASGI middleware authenticating Bearer Personal Access Tokens (`apt_...`) on every HTTP call."""

    def __init__(self, app: Any, core: Core):
        self.app = app
        self.core = core
        self._limiter = _AuthRateLimiter(core)
        self._audit_throttler = _AuthAuditThrottler()

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        # Health probe on /healthz stays unauthenticated for container liveness checks (no sensitive data).
        if scope.get("path") == "/healthz":
            await _send_json(send, 200, {"status": "ok", "service": "mcp"})
            return

        client = scope.get("client")
        ip = str(client[0]) if client else ""
        if await asyncio.to_thread(self._limiter.is_limited, ip):
            await _send_json(
                send, 429, {"code": "rate_limited", "message": "too many failed authentication attempts"},
                extra_headers=[(b"retry-after", b"60")],
            )
            return

        token_val = _extract_bearer(scope.get("headers") or [])
        if not token_val:
            await self._reject(send, 401, "invalid_token", "Bearer Authorization header is required", ip, "")
            return

        try:
            actor = await asyncio.to_thread(tokens.verify, self.core, token_val, ip=ip)
        except NotSignedIn as e:
            await self._reject(send, 401, e.code, str(e), ip, token_val)
            return
        except Forbidden as e:
            await self._reject(send, 403, e.code, str(e), ip, token_val)
            return

        if not await asyncio.to_thread(_may_use_mcp, self.core, actor):
            await self._reject(send, 403, "forbidden", "your role may not use MCP", ip, token_val)
            return

        reset_tok = _ACTOR.set(actor)
        try:
            await self.app(scope, receive, send)
        finally:
            _ACTOR.reset(reset_tok)

    async def _reject(self, send: Any, status: int, code: str, message: str, ip: str, token_val: str) -> None:
        await asyncio.to_thread(self._limiter.record_failure, ip)
        await asyncio.to_thread(_record_auth_failure, self.core, ip, code, token_val, self._audit_throttler)
        extra = [(b"www-authenticate", b'Bearer realm="AutoPwn MCP"')] if status == 401 else None
        await _send_json(send, status, {"code": code, "message": message}, extra_headers=extra)
