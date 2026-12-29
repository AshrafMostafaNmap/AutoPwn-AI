"""Proxy attribution, HMAC credentials, and content-addressed flow recording (T11.1)."""
from __future__ import annotations

import base64

from sqlalchemy import select

from autopwn.db.tables import HttpFlow, ScanRow
from autopwn.domain.vault import Vault
from autopwn.services import proxy as proxy_svc
from autopwn.services import tool_runs
from autopwn.settings import Settings
from tests.services.test_agent import NO_DNS, running


def test_hmac_credentials_roundtrip_and_rejects_forged_or_malformed():
    secret = "s" * 40
    user, mac = proxy_svc.credentials(secret, "run-abc-123")
    assert user == "run-abc-123"
    assert len(mac) == 64

    token = base64.b64encode(f"{user}:{mac}".encode()).decode()
    assert proxy_svc.authenticate(secret, f"Basic {token}") == "run-abc-123"

    # Forged MAC, wrong secret, malformed headers must all fail closed (Review Focus #1)
    assert proxy_svc.authenticate("other-" + secret, f"Basic {token}") is None
    bad_mac = base64.b64encode(f"{user}:{'0' * 64}".encode()).decode()
    assert proxy_svc.authenticate(secret, f"Basic {bad_mac}") is None
    assert proxy_svc.authenticate(secret, "") is None
    assert proxy_svc.authenticate(secret, "Bearer something") is None
    assert proxy_svc.authenticate(secret, "Basic !!!not-base64!!!") is None
    no_colon = base64.b64encode(b"nocolon").decode()
    assert proxy_svc.authenticate(secret, f"Basic {no_colon}") is None

    url = proxy_svc.proxy_url_for("http://proxy:8080", secret, "run-abc-123")
    assert url == f"http://run-abc-123:{mac}@proxy:8080"


def test_settings_reads_proxy_url_and_port():
    s = Settings.from_env({"AUTOPWN_PROXY_URL": "http://proxy:8080", "AUTOPWN_PROXY_PORT": "9090"})
    assert s.proxy_url == "http://proxy:8080"
    assert s.proxy_port == 9090


def test_lookup_run_resolves_tool_run_and_scan_with_effective_student_slice(world):
    sid = running(world, "ana", tool="http_request", targets=["10.0.0.5"])
    run = tool_runs.submit(world.core, world.actor("ana"), sid, "http_request",
                           {"targets": ["10.0.0.5"], "path": "/"}, resolver=NO_DNS)

    ctx = proxy_svc.lookup_run(world.core, run.id)
    assert ctx is not None
    assert ctx.kind == "tool_run"
    assert ctx.lab_id == "web" and ctx.owner_id == "ana" and ctx.session_id == sid and ctx.tool_run_id == run.id
    # Effective scope is lab ∩ ana's slice (10.0.0.5, 10.0.0.6), NOT 10.0.0.7
    assert ctx.scope.check(["10.0.0.5"]).allowed
    assert not ctx.scope.check(["10.0.0.7"]).allowed
    assert ctx.hosts == {"web.lab": "10.0.0.5", "router.lab": "10.0.0.1"}

    # Pipeline scan run_id attribution (used for nuclei -proxy without an agent session)
    with world.core.db.session() as s:
        scan = ScanRow(id="scan123", lab_id="web", requested_by="sam", status="running",
                       targets_requested=["10.0.0.5"], targets_resolved={"10.0.0.5": ["10.0.0.5"]})
        s.add(scan)
    scan_ctx = proxy_svc.lookup_run(world.core, "scan123")
    assert scan_ctx is not None
    assert scan_ctx.kind == "scan" and scan_ctx.session_id is None and scan_ctx.tool_run_id is None
    assert scan_ctx.scope.check(["10.0.0.7"]).allowed          # supervisor gets full lab scope
    assert not scan_ctx.scope.check(["10.0.0.1"]).allowed      # lab out_of_scope still excluded

    assert proxy_svc.lookup_run(world.core, "nonexistent-run") is None


def test_record_flow_scrubs_each_set_cookie_and_caps_oversized_body(world):
    sid = running(world, "ana", tool="http_request", targets=["10.0.0.5"])
    run = tool_runs.submit(world.core, world.actor("ana"), sid, "http_request",
                           {"targets": ["10.0.0.5"], "path": "/login"}, resolver=NO_DNS)
    ctx = proxy_svc.lookup_run(world.core, run.id)
    assert ctx is not None

    vault = Vault()
    big_body = b"A" * (proxy_svc.MAX_BODY_BYTES + 50_000)
    flow_id = proxy_svc.record_flow(
        world.core, ctx, method="POST", url="http://web.lab/login", host="web.lab", ip="10.0.0.5",
        status=200,
        req_headers=[("Host", "web.lab"), ("Authorization", "Bearer topsecret-jwt-value-99999")],
        resp_headers=[("Content-Type", "text/html"), ("Set-Cookie", "a=1"),
                      ("Set-Cookie", "session=super-secret-cookie-value-88888; HttpOnly")],
        req_body=b'{"user":"ana","session_id":"secret-sess-77777"}',
        resp_body=big_body,
        duration_ms=42, verdict="allowed", vault=vault,
    )
    with world.core.db.session() as s:
        row = s.scalars(select(HttpFlow).where(HttpFlow.id == flow_id)).one()
        assert "topsecret-jwt-value-99999" not in str(row.req_headers)
        assert "super-secret-cookie-value-88888" not in str(row.resp_headers)
        assert row.content_type == "text/html"
        assert row.duration_ms == 42
        assert len(row.req_body_ref) == 64 and len(row.resp_body_ref) == 64
        stored_resp = world.core.files.read(row.resp_body_ref)
        assert len(stored_resp) == proxy_svc.MAX_BODY_BYTES
        stored_req = world.core.files.read(row.req_body_ref)
        assert b"secret-sess-77777" not in stored_req
