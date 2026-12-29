"""Worker proxy routing (http_request, http_replay, nuclei -proxy) and flow detail API (T11.2, T11.3)."""
from __future__ import annotations

import http.server
import threading

from fastapi.testclient import TestClient

from autopwn.adapters import AdapterJob, AdapterResult
from autopwn.adapters.nuclei import NucleiAdapter
from autopwn.api.app import create_app
from autopwn.db.tables import HttpFlow, ToolRun
from autopwn.domain import Limits
from autopwn.services import auth, tool_runs
from autopwn.services import proxy as proxy_svc
from autopwn.worker import tools
from tests.services.test_agent import NO_DNS, running
from tests.world import PASSWORD


def _start_stub_proxy(secret: str):
    seen: list[dict] = []

    class ProxyHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            auth_hdr = self.headers.get("Proxy-Authorization", "")
            run_id = proxy_svc.authenticate(secret, auth_hdr)
            seen.append({"path": self.path, "run_id": run_id, "host": self.headers.get("Host", "")})
            if not run_id:
                self.send_response(407)
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"proxied-ok")

        def log_message(self, *a):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), ProxyHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, server.server_address[1], seen


def test_http_request_and_replay_route_through_proxy_with_hmac(world, monkeypatch):
    from autopwn.domain import profile_named
    monkeypatch.setattr(tools, "_limits", lambda _core: Limits(profile_named("balanced"), (("http", 0.5),)))
    tools.reset_governor()
    secret = world.core.settings.signing_secret()
    server, proxy_port, seen = _start_stub_proxy(secret)
    try:
        world.set(proxy_url=f"http://127.0.0.1:{proxy_port}")
        sid = running(world, "ana", tool="http_request", targets=["10.0.0.5"])
        run = tool_runs.submit(world.core, world.actor("ana"), sid, "http_request",
                               {"targets": ["10.0.0.5"], "path": "/check", "port": 8080}, resolver=NO_DNS)
        assert tools.run(world.core, run.id) == "completed"
        assert len(seen) == 1
        assert seen[0]["run_id"] == run.id
        assert seen[0]["path"].endswith("/check")

        # Seed a recorded flow and verify http_replay also routes through the proxy
        with world.core.db.session() as s:
            flow = HttpFlow(lab_id="web", owner_id="ana", session_id=sid, method="GET",
                            url="http://10.0.0.5:8080/replayed", host="10.0.0.5", ip="10.0.0.5",
                            status=200, req_headers={"Host": "10.0.0.5"}, resp_headers={}, verdict="allowed")
            s.add(flow)
            s.flush()
            flow_id = flow.id
        sid2 = running(world, "ana", tool="http_replay", targets=["10.0.0.5"])
        with world.core.db.session() as s:
            s.get(HttpFlow, flow_id).session_id = sid2
        run2 = tool_runs.submit(world.core, world.actor("ana"), sid2, "http_replay",
                                {"targets": ["10.0.0.5"], "flow_id": flow_id}, resolver=NO_DNS)
        assert tools.run(world.core, run2.id) == "completed"
        assert len(seen) == 2
        assert seen[1]["run_id"] == run2.id
    finally:
        server.shutdown()


def test_nuclei_build_argv_and_worker_pass_proxy_flag(world, monkeypatch):
    adapter = NucleiAdapter()
    job = AdapterJob(["http://10.0.0.5"], {"protocols": "http", "tags": "exposure",
                                          "proxy": "http://run1:mac@proxy:8080"})
    argv = adapter.build_argv(job, Limits())
    idx = argv.index("-proxy")
    assert argv[idx + 1] == "http://run1:mac@proxy:8080"

    captured: list[tuple[AdapterJob, object]] = []

    class FakeNuclei:
        def run(self, job, limits=None, *, vault=None, cancelled=None):
            captured.append((job, vault))
            return AdapterResult("nuclei")

    monkeypatch.setattr(tools, "get", lambda _name: FakeNuclei())
    world.set(proxy_url="http://proxy:8080")
    sid = running(world, "ana", tool="nuclei", targets=["10.0.0.5"])
    run = tool_runs.submit(world.core, world.actor("ana"), sid, "nuclei",
                           {"targets": ["10.0.0.5"], "web": True}, resolver=NO_DNS)
    assert tools.run(world.core, run.id) == "completed"
    assert len(captured) == 1
    job_cap, vault_cap = captured[0]
    expected_url = proxy_svc.proxy_url_for("http://proxy:8080", world.core.settings.signing_secret(), run.id)
    assert str(job_cap.options.get("proxy", "")).startswith("«secret:")
    assert vault_cap is not None and vault_cap.inject(job_cap.options["proxy"]) == expected_url


def test_api_get_flow_detail_enforces_owner_isolation_and_returns_body_preview(world):
    sid = running(world, "ana", tool="http_request", targets=["10.0.0.5"])
    run = tool_runs.submit(world.core, world.actor("ana"), sid, "http_request",
                           {"targets": ["10.0.0.5"], "path": "/"}, resolver=NO_DNS)
    ctx = proxy_svc.lookup_run(world.core, run.id)
    assert ctx is not None
    flow_id = proxy_svc.record_flow(
        world.core, ctx, method="POST", url="http://10.0.0.5/api", host="10.0.0.5", ip="10.0.0.5",
        status=200, req_headers=[("Authorization", "Bearer top-secret-token-12345")],
        resp_headers=[("Content-Type", "application/json")],
        req_body=b'{"hello":"world"}', resp_body=b'{"ok":true,"msg":"hello"}',
        duration_ms=25, verdict="allowed",
    )

    client = TestClient(create_app(world.core))
    ana_tok = auth.login(world.core, "ana", PASSWORD, ip="127.0.0.1").access
    ben_tok = auth.login(world.core, "ben", PASSWORD, ip="127.0.0.1").access

    ok = client.get(f"/api/agent/flows/{flow_id}", headers={"Authorization": f"Bearer {ana_tok}"})
    assert ok.status_code == 200
    body = ok.json()
    assert body["id"] == flow_id and body["duration_ms"] == 25
    assert "top-secret-token-12345" not in str(body["req_headers"])
    assert '{"ok":true,"msg":"hello"}' in body["resp_body_preview"]
    assert '{"hello":"world"}' in body["req_body_preview"]

    # Another student (ben) gets 404 — never 403 and never ana's flow (Review Focus #5, N2)
    other = client.get(f"/api/agent/flows/{flow_id}", headers={"Authorization": f"Bearer {ben_tok}"})
    assert other.status_code == 404
    assert world.core.db.session() is not None and ToolRun is not None


def test_nuclei_auto_detects_web_mode_for_urls_and_routes_via_proxy(world, monkeypatch):
    from autopwn.adapters import nuclei as nuclei_mod

    captured: list[tuple[AdapterJob, object]] = []

    class FakeNuclei:
        def run(self, job, limits=None, *, vault=None, cancelled=None):
            captured.append((job, vault))
            return AdapterResult("nuclei")

    monkeypatch.setattr(tools, "get", lambda _name: FakeNuclei())
    world.set(proxy_url="http://proxy:8080")
    sid = running(world, "ana", tool="nuclei", targets=["10.0.0.5"])
    run = tool_runs.submit(
        world.core, world.actor("ana"), sid, "nuclei",
        {"targets": ["10.0.0.5"], "urls": ["http://10.0.0.5:3000"]}, resolver=NO_DNS,
    )
    assert tools.run(world.core, run.id) == "completed"
    job_cap, vault_cap = captured[-1]
    assert job_cap.options["protocols"] == nuclei_mod.WEB["protocols"]
    assert str(job_cap.options.get("proxy", "")).startswith("«secret:proxy.")
    assert vault_cap is not None


def test_http_request_drops_pinned_host_when_proxied_and_records_body_refs_direct(world, monkeypatch):
    import http.server
    import threading

    from sqlalchemy import select

    from autopwn.db.tables import HttpFlow
    from autopwn.domain import profile_named
    from autopwn.worker.tools import http as http_tools

    seen_hosts: list[str] = []

    class ProxySpy(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            seen_hosts.append(self.headers.get("Host", ""))
            length = int(self.headers.get("Content-Length", "0"))
            _ = self.rfile.read(length)
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"proxied-body")

        def log_message(self, *a):
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), ProxySpy)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        port = srv.server_address[1]
        monkeypatch.setattr(tools, "_limits", lambda _core: Limits(profile_named("balanced")))
        tools.reset_governor()
        world.set(proxy_url=f"http://127.0.0.1:{port}")
        # Unit check: _sanitize_request_headers omits Host when pin_host=False
        hdrs = http_tools._sanitize_request_headers("10.0.0.5", {"X-Test": "1"}, pin_host=False)
        assert "Host" not in hdrs and "host" not in {k.lower() for k in hdrs}
        hdrs_direct = http_tools._sanitize_request_headers("10.0.0.5", {"X-Test": "1"}, pin_host=True)
        assert hdrs_direct["Host"] == "10.0.0.5"
    finally:
        srv.shutdown()

    # Non-proxy fallback must reuse proxy_svc.record_flow and persist req/resp body refs!
    class DirectHandler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            _ = self.rfile.read(length)
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"direct-response-body")

        def log_message(self, *a):
            pass

    srv2 = http.server.ThreadingHTTPServer(("127.0.0.1", 0), DirectHandler)
    threading.Thread(target=srv2.serve_forever, daemon=True).start()
    try:
        port2 = srv2.server_address[1]
        world.set(proxy_url="")
        sid = running(world, "ana", tool="http_request", targets=["10.0.0.5"])
        run = tool_runs.submit(world.core, world.actor("ana"), sid, "http_request",
                               {"targets": ["10.0.0.5"], "port": port2, "method": "POST", "body": "req-payload"},
                               resolver=NO_DNS)
        with world.core.db.session() as s:
            row = s.get(ToolRun, run.id)
            row.args = {**row.args, "_resolved": ["127.0.0.1"]}
        assert tools.run(world.core, run.id) == "completed"
        with world.core.db.session() as s:
            flow = s.scalars(select(HttpFlow).where(HttpFlow.tool_run_id == run.id)).one()
            assert flow.req_body_ref and world.core.files.read(flow.req_body_ref) == b"req-payload"
            assert flow.resp_body_ref and world.core.files.read(flow.resp_body_ref) == b"direct-response-body"
    finally:
        srv2.shutdown()


def test_http_request_stores_full_body_ref_and_records_extra_artifact(world, monkeypatch):
    import json

    from autopwn.db.tables import AgentSession
    from autopwn.domain import profile_named

    large_js = "var a = 1;\n" + ("// padding-line\n" * 150) + "var secret_marker = 'ok';\n"
    assert len(large_js) > 1200

    class JsHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            data = large_js.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/javascript")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *a):
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), JsHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        port = srv.server_address[1]
        monkeypatch.setattr(tools, "_limits", lambda _core: Limits(profile_named("balanced")))
        tools.reset_governor()
        world.set(proxy_url="")
        sid = running(world, "ana", tool="http_request", targets=["10.0.0.5"])
        run = tool_runs.submit(
            world.core, world.actor("ana"), sid, "http_request",
            {"targets": ["10.0.0.5"], "port": port, "path": "/app.js"}, resolver=NO_DNS,
        )
        with world.core.db.session() as s:
            row = s.get(ToolRun, run.id)
            row.args = {**row.args, "_resolved": ["127.0.0.1"]}
        assert tools.run(world.core, run.id) == "completed"
        with world.core.db.session() as s:
            row = s.get(ToolRun, run.id)
            meta_art = row.args["_artifact"]
            sess = s.get(AgentSession, sid)
            mem_arts = list((sess.memory or {}).get("artifacts") or [])
        summary = json.loads(world.core.files.read(meta_art).decode("utf-8"))["summary"]
        body_ref = summary["body_ref"]
        assert body_ref in mem_arts
        assert "var secret_marker = 'ok';" in world.core.files.read(body_ref).decode("utf-8")
    finally:
        srv.shutdown()


def test_allowed_hosts_accepts_url_hostname_and_start_pipeline_scan_maps_quiet(world):
    from autopwn.db.findings import Origin
    from autopwn.worker.tools.scanners import _allowed_hosts, _assert_url_hosts_allowed, _start_pipeline_scan

    allowed = _allowed_hosts({"url": "http://web.lab:8080/api"}, ["10.0.0.5"])
    assert "web.lab" in allowed
    assert _assert_url_hosts_allowed(["http://web.lab:8080/api"], {"url": "http://web.lab:8080/api"}, ["10.0.0.5"])

    sid = running(world, "ana", tool="start_pipeline_scan", targets=["10.0.0.5"])
    origin = Origin("web", "ana", "agent", session_id=sid)
    for prof in ("quiet", "gentle"):
        out = _start_pipeline_scan(world.core, origin, {"targets": ["10.0.0.5"], "profile": prof}, ["10.0.0.5"])
        assert out.summary["rate_profile"] == "quiet"
        assert out.summary["status"] == "queued"
        # Cancel so next iteration stays within student 1-queued cap
        from autopwn.services import scans as scans_svc
        scans_svc.cancel(world.core, world.actor("ana"), out.summary["scan"])

