"""Tests for MCP Personal Access Token authentication middleware and ContextVar isolation (T13.2)."""
from __future__ import annotations

import asyncio

import httpx
import pytest
from sqlalchemy import select
from starlette.applications import Starlette
from starlette.responses import JSONResponse
from starlette.routing import Route

from autopwn.db.tables import AuditEvent, User
from autopwn.mcp.auth import PatAuthMiddleware, current_actor
from autopwn.services import tokens
from autopwn.settings import Settings


def _make_probe_app(core):
    async def whoami(request):
        actor = current_actor()
        if request.query_params.get("delay"):
            await asyncio.sleep(float(request.query_params["delay"]))
        if request.query_params.get("boom"):
            raise RuntimeError("boom")
        return JSONResponse({"id": actor.id, "username": actor.username, "role": actor.role, "kind": actor.kind})

    app = Starlette(routes=[Route("/mcp", whoami, methods=["GET", "POST"])])
    return PatAuthMiddleware(app, core)


def test_settings_mcp_defaults():
    cfg = Settings.from_env({})
    assert cfg.mcp_port == 8444
    assert cfg.mcp_enabled is True
    assert cfg.cookie_secure is True
    assert cfg.mcp_allowed_hosts == ""
    assert cfg.mcp_auth_per_minute == 30
    custom = Settings.from_env({
        "AUTOPWN_MCP_PORT": "9444",
        "AUTOPWN_MCP_ENABLED": "0",
        "AUTOPWN_COOKIE_SECURE": "0",
        "AUTOPWN_MCP_ALLOWED_HOSTS": "mcp.local:8444,127.0.0.1:8444",
        "AUTOPWN_MCP_AUTH_PER_MINUTE": "10",
    })
    assert custom.mcp_port == 9444
    assert custom.mcp_enabled is False
    assert custom.cookie_secure is False
    assert custom.mcp_allowed_hosts == "mcp.local:8444,127.0.0.1:8444"
    assert custom.mcp_auth_per_minute == 10


@pytest.mark.asyncio
async def test_pat_middleware_rejects_missing_invalid_revoked_must_change_and_viewer(world):
    core = world.core
    app = _make_probe_app(core)
    ana = world.actor("ana")
    created = tokens.create(core, ana, "mcp-test")

    transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
    async with httpx.AsyncClient(transport=transport, base_url="http://mcp.local") as client:
        # Missing header -> 401 with unified {code, message} error payload
        r = await client.get("/mcp")
        assert r.status_code == 401
        body = r.json()
        assert body["code"] == "invalid_token"
        assert "authorization" in body["message"].lower()
        assert "detail" not in body

        # Non-Bearer / bogus token -> 401
        assert (await client.get("/mcp", headers={"Authorization": "Basic abc"})).status_code == 401
        assert (await client.get("/mcp", headers={"Authorization": "Bearer apt_forged_token_value"})).status_code == 401

        # Valid PAT -> 200 with Ana's Actor
        ok = await client.get("/mcp", headers={"Authorization": f"Bearer {created.value}"})
        assert ok.status_code == 200
        assert ok.json()["id"] == "ana" and ok.json()["kind"] == "agent"
        assert current_actor() is None  # reset cleanly after request

        # Exception inside inner app still resets ContextVar cleanly
        err = await client.get("/mcp?boom=1", headers={"Authorization": f"Bearer {created.value}"})
        assert err.status_code == 500
        assert current_actor() is None

        # User flagged must_change -> 401
        with core.db.session() as s:
            s.get(User, "ana").must_change = True
        mc = await client.get("/mcp", headers={"Authorization": f"Bearer {created.value}"})
        assert mc.status_code == 401
        with core.db.session() as s:
            s.get(User, "ana").must_change = False

        # Role demoted to viewer -> 403
        with core.db.session() as s:
            s.get(User, "ana").role = "viewer"
        vw = await client.get("/mcp", headers={"Authorization": f"Bearer {created.value}"})
        assert vw.status_code == 403
        with core.db.session() as s:
            s.get(User, "ana").role = "student"

        # Revoked PAT -> 401 + sanitized audit trail (never logs raw token!)
        tokens.revoke(core, ana, created.row.id)
        rev = await client.get("/mcp", headers={"Authorization": f"Bearer {created.value}"})
        assert rev.status_code == 401
        with core.db.session() as s:
            events = s.scalars(select(AuditEvent).where(AuditEvent.action == "mcp.auth_failed")).all()
            assert len(events) >= 2
            assert all(ev.lab_id is None and ev.actor_type == "system" for ev in events)
            assert all(created.value not in str(ev.data) for ev in events)
            assert all("apt_forged_token_value" not in str(ev.data) for ev in events)


@pytest.mark.asyncio
async def test_pat_middleware_rate_limits_failed_auth_per_ip(world):
    core = world.core
    object.__setattr__(core.settings, "mcp_auth_per_minute", 2)
    app = _make_probe_app(core)
    transport = httpx.ASGITransport(app=app, client=("192.0.2.55", 50000))
    async with httpx.AsyncClient(transport=transport, base_url="http://mcp.local") as client:
        r1 = await client.get("/mcp", headers={"Authorization": "Bearer apt_bad_1"})
        r2 = await client.get("/mcp", headers={"Authorization": "Bearer apt_bad_2"})
        r3 = await client.get("/mcp", headers={"Authorization": "Bearer apt_bad_3"})
        assert r1.status_code == 401
        assert r2.status_code == 401
        assert r3.status_code == 429
        assert r3.json()["code"] == "rate_limited"
        assert "retry-after" in {k.lower() for k in r3.headers}


@pytest.mark.asyncio
async def test_pat_middleware_isolates_concurrent_actors(world):
    core = world.core
    app = _make_probe_app(core)
    tok_ana = tokens.create(core, world.actor("ana"), "ana-mcp").value
    tok_sam = tokens.create(core, world.actor("sam"), "sam-mcp").value

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://mcp.local") as client:
        r_ana, r_sam = await asyncio.gather(
            client.get("/mcp?delay=0.05", headers={"Authorization": f"Bearer {tok_ana}"}),
            client.get("/mcp?delay=0.01", headers={"Authorization": f"Bearer {tok_sam}"}),
        )
    assert r_ana.status_code == 200 and r_ana.json()["id"] == "ana"
    assert r_sam.status_code == 200 and r_sam.json()["id"] == "sam"
    assert current_actor() is None


def test_mcp_dns_rebinding_enabled_by_default_and_bounded_rate_limiter(world):
    from autopwn.mcp.auth import _AuthRateLimiter
    from autopwn.mcp.server import _transport_security

    sec = _transport_security(world.core)
    assert sec.enable_dns_rebinding_protection is True
    assert any("localhost" in h for h in sec.allowed_hosts)

    lim = _AuthRateLimiter(world.core)
    lim.record_failure("192.0.2.10")
    lim.record_failure("192.0.2.10")
    keys = list(world.core.redis.keys("autopwn:mcp:authfail:*"))
    ip_keys = [k for k in keys if not str(k).endswith(("__ips__", "__overflow__"))]
    assert len(ip_keys) == 1
    assert world.core.redis.type(ip_keys[0]) in ("zset", b"zset")


@pytest.mark.asyncio
async def test_mcp_auth_audit_throttled_and_lru_bounded(world):
    from autopwn.mcp.auth import _AuthAuditThrottler, _AuthRateLimiter

    # Audit throttle: #1, #5, #10 allowed within 60s; #2..#4, #6..#9, #11..#15 suppressed with summary count
    throttler = _AuthAuditThrottler()
    emitted = []
    for _ in range(15):
        allow, suppressed = throttler.should_record("203.0.113.7", 1000.0)
        if allow:
            emitted.append(suppressed)
    assert len(emitted) == 3  # #1, #5, #10
    assert emitted[1] == 3    # #2, #3, #4 suppressed before #5
    assert emitted[2] == 4    # #6..#9 suppressed before #10
    # After 60s window expires, next failure logs with the 5 suppressed from #11..#15
    allow, suppressed = throttler.should_record("203.0.113.7", 1061.0)
    assert allow is True and suppressed == 5

    # Global cap of 20/min across distinct IPs
    g_throttler = _AuthAuditThrottler()
    g_allowed = sum(1 for i in range(30) if g_throttler.should_record(f"198.51.100.{i}", 2000.0)[0])
    assert g_allowed == 20

    # Memory fallback is a true OrderedDict LRU (accessing oldest keeps it alive on eviction)
    from collections import OrderedDict

    object.__setattr__(world.core, "redis", None)
    lim = _AuthRateLimiter(world.core)
    assert isinstance(lim._windows, OrderedDict)
    lim._max_ips = 2  # type: ignore[attr-defined]
    lim.record_failure("10.1.1.1")
    lim.record_failure("10.1.1.2")
    assert lim.is_limited("10.1.1.1") is False  # touch 10.1.1.1 -> becomes MRU
    lim.record_failure("10.1.1.3")
    assert "10.1.1.1" in lim._windows and "10.1.1.2" not in lim._windows


@pytest.mark.asyncio
async def test_pat_middleware_enforces_tokens_manage_deny_override(world):
    from autopwn.services import permissions

    core = world.core
    app = _make_probe_app(core)
    ana = world.actor("ana")
    root = world.actor("root")
    created = tokens.create(core, ana, "mcp-override-test")
    headers = {"Authorization": f"Bearer {created.value}"}

    transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
    async with httpx.AsyncClient(transport=transport, base_url="http://mcp.local") as client:
        assert (await client.get("/mcp", headers=headers)).status_code == 200

        permissions.set_user_permission(core, root, "ana", "tokens.manage", effect="deny", reason="suspend mcp")
        denied = await client.get("/mcp", headers=headers)
        assert denied.status_code == 403
        assert denied.json()["code"] == "forbidden"
        assert current_actor() is None

        # Expired deny override restores access cleanly.
        permissions.set_user_permission(
            core, root, "ana", "tokens.manage", effect="deny",
            reason="expired", expires_at=core.clock() - 10,
        )
        assert (await client.get("/mcp", headers=headers)).status_code == 200

        permissions.clear_user_permission(core, root, "ana", "tokens.manage")
        assert (await client.get("/mcp", headers=headers)).status_code == 200
