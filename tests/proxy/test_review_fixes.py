"""TDD regression tests for all Critical and Important P11 review findings."""
from __future__ import annotations

import asyncio
import base64
import http.server
import sys
import threading
import types

from sqlalchemy import select

from autopwn.adapters import AdapterResult
from autopwn.db.tables import HttpFlow, Lab, ToolRun
from autopwn.domain import Limits, profile_named
from autopwn.proxy.addon import AutoPwnAddon
from autopwn.proxy.gate import ProxyGate
from autopwn.services import proxy as proxy_svc
from autopwn.services import tool_runs
from autopwn.worker import tools
from tests.services.test_agent import NO_DNS, running


def _auth(secret: str, run_id: str) -> str:
    u, m = proxy_svc.credentials(secret, run_id)
    return "Basic " + base64.b64encode(f"{u}:{m}".encode()).decode()


class _FakeHeaders:
    """Mimics mitmproxy Headers: stores multi-value fields and supports get/clear/add/[]/fields."""

    def __init__(self, items: list[tuple[str, str]]):
        self._items = list(items)

    @property
    def fields(self) -> list[tuple[bytes, bytes]]:
        return [(k.encode("latin-1"), v.encode("latin-1")) for k, v in self._items]

    def get(self, key: str, default: str = "") -> str:
        low = key.lower()
        for k, v in self._items:
            if k.lower() == low:
                return v
        return default

    def clear(self) -> None:
        self._items.clear()

    def add(self, key: str, value: str) -> None:
        self._items.append((key, value))

    def __setitem__(self, key: str, value: str) -> None:
        low = key.lower()
        self._items = [(k, v) for k, v in self._items if k.lower() != low]
        self._items.append((key, value))


class _FakeRequest:
    """Mimics mitmproxy HTTPRequest, including host setter overwriting Host header."""

    def __init__(self, method: str, url: str, host: str, headers: list[tuple[str, str]], body: bytes = b""):
        self.method = method
        self.pretty_url = url
        self._host = host
        self.headers = _FakeHeaders(headers)
        self.raw_content = body

    @property
    def host(self) -> str:
        return self._host

    @host.setter
    def host(self, value: str) -> None:
        self._host = value
        # Real mitmproxy overwrites Host when req.host is assigned.
        self.headers["Host"] = value

    @property
    def host_header(self) -> str:
        return self.headers.get("Host", self._host)

    @host_header.setter
    def host_header(self, value: str) -> None:
        self.headers["Host"] = value

    @property
    def pretty_host(self) -> str:
        return self.headers.get("Host", self._host) or self._host


class _FakeFlow:
    def __init__(self, req: _FakeRequest, client_conn=None):
        self.request = req
        self.response = None
        self.metadata: dict = {}
        self.client_conn = client_conn if client_conn is not None else types.SimpleNamespace(id="conn-1")


def _install_fake_mitmproxy(monkeypatch):
    class _FakeResp:
        @staticmethod
        def make(status: int, content: bytes = b"", headers: dict | None = None):
            return types.SimpleNamespace(status_code=status, raw_content=content, headers=_FakeHeaders(list((headers or {}).items())))

    http_mod = types.ModuleType("mitmproxy.http")
    http_mod.Response = _FakeResp
    root_mod = types.ModuleType("mitmproxy")
    root_mod.http = http_mod
    monkeypatch.setitem(sys.modules, "mitmproxy", root_mod)
    monkeypatch.setitem(sys.modules, "mitmproxy.http", http_mod)


def test_addon_http_connect_enforces_auth_scope_and_tunnel_context(world, monkeypatch):
    _install_fake_mitmproxy(monkeypatch)
    sid = running(world, "ana", tool="http_request", targets=["10.0.0.5"])
    run = tool_runs.submit(world.core, world.actor("ana"), sid, "http_request",
                           {"targets": ["10.0.0.5"], "path": "/"}, resolver=NO_DNS)
    auth = _auth(world.core.settings.signing_secret(), run.id)
    addon = AutoPwnAddon(ProxyGate(world.core, resolver=NO_DNS))

    # 1. Unauthenticated CONNECT -> 407
    f_unauth = _FakeFlow(_FakeRequest("CONNECT", "https://web.lab:443", "web.lab", []))
    asyncio.run(addon.http_connect(f_unauth))
    assert f_unauth.response is not None and f_unauth.response.status_code == 407

    # 2. Out-of-scope CONNECT -> 403
    f_oob = _FakeFlow(_FakeRequest("CONNECT", "https://127.0.0.1:5432", "127.0.0.1", [("Proxy-Authorization", auth)]))
    asyncio.run(addon.http_connect(f_oob))
    assert f_oob.response is not None and f_oob.response.status_code == 403

    # 3. Valid in-scope CONNECT pins IP and binds tunnel context for inner HTTPS request (no Proxy-Auth on inner req)
    conn = types.SimpleNamespace(id="conn-https-1")
    f_ok = _FakeFlow(_FakeRequest("CONNECT", "https://web.lab:443", "web.lab", [("Proxy-Authorization", auth)]), conn)
    asyncio.run(addon.http_connect(f_ok))
    assert f_ok.response is None
    assert f_ok.request.host == "10.0.0.5"

    f_inner = _FakeFlow(_FakeRequest("GET", "https://web.lab/secret", "web.lab", [("Host", "web.lab")]), conn)
    asyncio.run(addon.request(f_inner))
    assert f_inner.response is None
    assert f_inner.request.host == "10.0.0.5"
    assert f_inner.request.headers.get("Host") == "web.lab"


def test_addon_request_blocks_spoofed_host_header_and_preserves_vhost_on_pin(world, monkeypatch):
    _install_fake_mitmproxy(monkeypatch)
    sid = running(world, "ana", tool="http_request", targets=["10.0.0.5"])
    run = tool_runs.submit(world.core, world.actor("ana"), sid, "http_request",
                           {"targets": ["10.0.0.5"], "path": "/"}, resolver=NO_DNS)
    auth = _auth(world.core.settings.signing_secret(), run.id)
    addon = AutoPwnAddon(ProxyGate(world.core, resolver=NO_DNS))

    # Destination is 127.0.0.1, spoofed Host header claims web.lab -> MUST deny 403 (Critical #2)
    f_spoof = _FakeFlow(_FakeRequest("GET", "http://127.0.0.1/admin", "127.0.0.1",
                                     [("Proxy-Authorization", auth), ("Host", "web.lab")]))
    asyncio.run(addon.request(f_spoof))
    assert f_spoof.response is not None and f_spoof.response.status_code == 403

    # Legitimate request to web.lab -> pins req.host=10.0.0.5 while preserving Host: web.lab
    f_legit = _FakeFlow(_FakeRequest("GET", "http://web.lab/ok", "web.lab",
                                     [("Proxy-Authorization", auth), ("Host", "web.lab")]))
    asyncio.run(addon.request(f_legit))
    assert f_legit.response is None
    assert f_legit.request.host == "10.0.0.5"
    assert f_legit.request.headers.get("Host") == "web.lab"


def test_store_body_scrubs_non_utf8_and_flow_detail_scrubs_across_preview_boundary(world):
    sid = running(world, "ana", tool="http_request", targets=["10.0.0.5"])
    run = tool_runs.submit(world.core, world.actor("ana"), sid, "http_request",
                           {"targets": ["10.0.0.5"], "path": "/"}, resolver=NO_DNS)
    ctx = proxy_svc.lookup_run(world.core, run.id)
    assert ctx is not None

    # Binary bytes (\xff\xfe) mixed with secret + UTF-8 multi-byte char split at MAX_BODY_BYTES (Critical #5)
    raw = b"\xff\xfeAuthorization: Bearer binary-secret-99999\r\n" + (b"x" * (proxy_svc.MAX_BODY_BYTES - 48)) + "é".encode()
    fid = proxy_svc.record_flow(
        world.core, ctx, method="POST", url="http://10.0.0.5/bin", host="10.0.0.5", ip="10.0.0.5",
        status=200, req_headers=[], resp_headers=[], req_body=b"", resp_body=raw, verdict="allowed",
    )
    with world.core.db.session() as s:
        row = s.get(HttpFlow, fid)
        stored = world.core.files.read(row.resp_body_ref)
        assert b"binary-secret-99999" not in stored

    # Secret straddling max_preview=100 boundary in flow_detail must still be redacted before slicing
    boundary_body = (b"a" * 80) + b'{"token":"boundary-secret-value-123456"}'
    ref = world.core.files.put(boundary_body)
    with world.core.db.session() as s:
        row2 = HttpFlow(lab_id="web", owner_id="ana", session_id=sid, method="GET", url="http://10.0.0.5/b",
                        host="10.0.0.5", ip="10.0.0.5", status=200, resp_body_ref=ref, verdict="allowed")
        s.add(row2)
        s.flush()
        fid2 = row2.id
    _, _, preview = tool_runs.flow_detail(world.core, world.actor("ana"), fid2, max_preview=100)
    assert "boundary-secret-value" not in preview


def test_lookup_run_rejects_terminal_runs_and_locked_or_unauthorized_lab(world):
    sid = running(world, "ana", tool="http_request", targets=["10.0.0.5"])
    run = tool_runs.submit(world.core, world.actor("ana"), sid, "http_request",
                           {"targets": ["10.0.0.5"], "path": "/"}, resolver=NO_DNS)
    assert proxy_svc.lookup_run(world.core, run.id) is not None

    # Terminal run status -> rejected (Important #5)
    world.change(ToolRun, run.id, status="completed")
    assert proxy_svc.lookup_run(world.core, run.id) is None

    world.change(ToolRun, run.id, status="running")
    world.change(Lab, "web", locked=True)
    assert proxy_svc.lookup_run(world.core, run.id) is None

    world.change(Lab, "web", locked=False, authorization=None)
    assert proxy_svc.lookup_run(world.core, run.id) is None


def test_http_replay_enforces_task_targets_verdict_body_and_blocks_mutations(world):
    received_bodies: list[bytes] = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            n = int(self.headers.get("Content-Length", "0"))
            received_bodies.append(self.rfile.read(n))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, *a):
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    port = srv.server_address[1]
    try:
        sid = running(world, "ana", tool="http_replay", targets=["10.0.0.5"])
        body_ref = world.core.files.put(b"original-post-payload")
        with world.core.db.session() as s:
            f_other = HttpFlow(lab_id="web", owner_id="ana", session_id=sid, method="GET",
                               url=f"http://10.0.0.6:{port}/x", host="10.0.0.6", ip="10.0.0.6",
                               status=200, req_headers={}, resp_headers={}, verdict="allowed")
            f_denied = HttpFlow(lab_id="web", owner_id="ana", session_id=sid, method="GET",
                                url=f"http://10.0.0.5:{port}/x", host="10.0.0.5", ip="10.0.0.5",
                                status=403, req_headers={}, resp_headers={}, verdict="denied")
            f_post = HttpFlow(lab_id="web", owner_id="ana", session_id=sid, method="POST",
                              url=f"http://10.0.0.5:{port}/submit", host="10.0.0.5", ip="10.0.0.5",
                              status=200, req_headers={"host": "10.0.0.5", "content-length": "999"},
                              resp_headers={}, req_body_ref=body_ref, verdict="allowed")
            s.add_all([f_other, f_denied, f_post])
            s.flush()
            id_other, id_denied, id_post = f_other.id, f_denied.id, f_post.id

        # Flow belonging to 10.0.0.6 when current task only allows 10.0.0.5 -> MUST fail (R15)
        r1 = tool_runs.submit(world.core, world.actor("ana"), sid, "http_replay",
                              {"targets": ["10.0.0.5"], "flow_id": id_other}, resolver=NO_DNS)
        assert tools.run(world.core, r1.id) == "failed"

        # Denied flow -> MUST fail
        r2 = tool_runs.submit(world.core, world.actor("ana"), sid, "http_replay",
                              {"targets": ["10.0.0.5"], "flow_id": id_denied}, resolver=NO_DNS)
        assert tools.run(world.core, r2.id) == "failed"

        # Mutating overrides on Klass.TOUCH http_replay -> MUST fail (G86)
        r3 = tool_runs.submit(world.core, world.actor("ana"), sid, "http_replay",
                              {"targets": ["10.0.0.5"], "flow_id": id_post, "body": "tampered"}, resolver=NO_DNS)
        assert tools.run(world.core, r3.id) == "failed"

        # Unchanged replay preserves original req_body_ref (fresh session since T1 had max_calls=3)
        sid_ok = running(world, "ana", tool="http_replay", targets=["10.0.0.5"])
        with world.core.db.session() as s:
            f_ok = s.get(HttpFlow, id_post)
            f_ok.session_id = sid_ok
            f_ok.ip = "127.0.0.1"
        r4 = tool_runs.submit(world.core, world.actor("ana"), sid_ok, "http_replay",
                              {"targets": ["10.0.0.5"], "flow_id": id_post}, resolver=NO_DNS)
        with world.core.db.session() as s:
            row = s.get(ToolRun, r4.id)
            row.args = {**row.args, "_resolved": ["127.0.0.1"]}
        assert tools.run(world.core, r4.id) == "completed"
        assert received_bodies == [b"original-post-payload"]
    finally:
        srv.shutdown()


def test_direct_http_scrubs_req_headers_and_nuclei_hides_proxy_credentials(world, monkeypatch):
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, *a):
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    port = srv.server_address[1]
    try:
        sid = running(world, "ana", tool="http_request", targets=["10.0.0.5"])
        run = tool_runs.submit(world.core, world.actor("ana"), sid, "http_request",
                               {"targets": ["10.0.0.5"], "port": port, "path": "/",
                                "headers": {"Authorization": "Bearer direct-secret-11111"}}, resolver=NO_DNS)
        with world.core.db.session() as s:
            row = s.get(ToolRun, run.id)
            row.args = {**row.args, "_resolved": ["127.0.0.1"]}
        assert tools.run(world.core, run.id) == "completed"
        with world.core.db.session() as s:
            flow = s.scalars(select(HttpFlow).where(HttpFlow.tool_run_id == run.id)).one()
            assert "direct-secret-11111" not in str(flow.req_headers)
    finally:
        srv.shutdown()

    # Nuclei proxy credentials must be passed via Vault placeholder, and error strings must be redacted (Important #2)
    seen: list[tuple[dict, object]] = []

    class FakeNuclei:
        def run(self, job, limits=None, *, vault=None, cancelled=None):
            seen.append((dict(job.options), vault))
            return AdapterResult("nuclei", error="failed via http://run1:supersecretmac@proxy:8080")

    monkeypatch.setattr(tools, "get", lambda _n: FakeNuclei())
    monkeypatch.setattr(tools, "_limits", lambda _c: Limits(profile_named("balanced")))
    world.set(proxy_url="http://proxy:8080")
    sid2 = running(world, "ana", tool="nuclei", targets=["10.0.0.5"])
    run2 = tool_runs.submit(world.core, world.actor("ana"), sid2, "nuclei",
                            {"targets": ["10.0.0.5"], "web": True}, resolver=NO_DNS)
    assert tools.run(world.core, run2.id) == "failed"
    opts, vault = seen[0]
    assert opts["proxy"].startswith("«secret:")
    assert vault is not None and "@" in vault.inject(opts["proxy"])
    with world.core.db.session() as s:
        err = s.get(ToolRun, run2.id).error
        assert "supersecretmac" not in err and "***" in err


def test_addon_preserves_sni_for_domains_and_pins_persistent_confdir(world, monkeypatch):
    from autopwn.proxy.addon import _proxy_options

    _install_fake_mitmproxy(monkeypatch)
    opts = _proxy_options(world.core.settings)
    assert opts["confdir"] == str(world.core.settings.data_dir / "mitmproxy")
    assert opts["ssl_insecure"] is True
    assert (world.core.settings.data_dir / "mitmproxy").is_dir()

    sid = running(world, "ana", tool="http_request", targets=["10.0.0.5"])
    run = tool_runs.submit(world.core, world.actor("ana"), sid, "http_request",
                           {"targets": ["10.0.0.5"], "path": "/"}, resolver=NO_DNS)
    auth = _auth(world.core.settings.signing_secret(), run.id)
    addon = AutoPwnAddon(ProxyGate(world.core, resolver=NO_DNS))

    # Domain CONNECT preserves SNI while pinning IP
    conn = types.SimpleNamespace(id="conn-sni-1")
    f_conn = _FakeFlow(_FakeRequest("CONNECT", "https://web.lab:443", "web.lab", [("Proxy-Authorization", auth)]), conn)
    f_conn.server_conn = types.SimpleNamespace(sni=None)
    asyncio.run(addon.http_connect(f_conn))
    assert f_conn.response is None
    assert f_conn.request.host == "10.0.0.5"
    assert f_conn.server_conn.sni == "web.lab"

    # Domain HTTPS request preserves SNI even with explicit port in Host header
    f_req = _FakeFlow(_FakeRequest("GET", "https://web.lab:8443/app", "web.lab", [("Host", "web.lab:8443")]), conn)
    f_req.server_conn = types.SimpleNamespace(sni=None)
    asyncio.run(addon.request(f_req))
    assert f_req.response is None
    assert f_req.request.host == "10.0.0.5"
    assert f_req.server_conn.sni == "web.lab"

    # Raw IP literal MUST NOT set SNI
    f_ip = _FakeFlow(_FakeRequest("GET", "https://10.0.0.5/app", "10.0.0.5",
                                  [("Proxy-Authorization", auth), ("Host", "10.0.0.5")]))
    f_ip.server_conn = types.SimpleNamespace(sni=None)
    asyncio.run(addon.request(f_ip))
    assert f_ip.response is None
    assert f_ip.server_conn.sni is None


def test_non_session_tunnel_revalidates_inactive_run(world, monkeypatch):
    _install_fake_mitmproxy(monkeypatch)
    sid = running(world, "ana", tool="http_request", targets=["10.0.0.5"])
    run = tool_runs.submit(world.core, world.actor("ana"), sid, "http_request",
                           {"targets": ["10.0.0.5"], "path": "/"}, resolver=NO_DNS)
    auth = _auth(world.core.settings.signing_secret(), run.id)
    addon = AutoPwnAddon(ProxyGate(world.core, resolver=NO_DNS))

    conn = types.SimpleNamespace(id="conn-rev-1")
    f_conn = _FakeFlow(_FakeRequest("CONNECT", "https://web.lab:443", "web.lab", [("Proxy-Authorization", auth)]), conn)
    asyncio.run(addon.http_connect(f_conn))
    assert f_conn.response is None

    # Now finish/cancel the run — subsequent request on same open tunnel MUST be denied 403!
    world.change(ToolRun, run.id, status="cancelled")
    f_inner = _FakeFlow(_FakeRequest("GET", "https://web.lab/after", "web.lab", [("Host", "web.lab")]), conn)
    asyncio.run(addon.request(f_inner))
    assert f_inner.response is not None and f_inner.response.status_code == 403


def test_proxy_denies_when_lab_window_closed(world):
    sid = running(world, "ana", tool="http_request", targets=["10.0.0.5"])
    run = tool_runs.submit(world.core, world.actor("ana"), sid, "http_request",
                           {"targets": ["10.0.0.5"], "path": "/"}, resolver=NO_DNS)
    assert proxy_svc.lookup_run(world.core, run.id) is not None
    # Set window to a closed day/hour relative to world.clock() (Saturday 2026-12-12 12:00 UTC)
    world.change(Lab, "web", window={"days": [0], "start": "09:00", "end": "10:00", "tz": "UTC"})
    assert proxy_svc.lookup_run(world.core, run.id) is None


def test_proxy_origin_scoped_injection_and_debounced_vault_save(world, monkeypatch):
    from autopwn.domain.vault import Vault

    _install_fake_mitmproxy(monkeypatch)
    sid = running(world, "ana", tool="http_request", targets=["10.0.0.5", "10.0.0.6"])
    run = tool_runs.submit(world.core, world.actor("ana"), sid, "http_request",
                           {"targets": ["10.0.0.5"], "path": "/"}, resolver=NO_DNS)
    auth = _auth(world.core.settings.signing_secret(), run.id)
    v = Vault()
    ph = v.tokenize("ORIGIN_BOUND_TOK_77", kind="cookie", origin="http://web.lab:80")
    gate = ProxyGate(world.core, resolver=NO_DNS, vault_for=lambda _sid: v)

    # Matching origin injects
    dec_ok, hdrs_ok, _ = gate.check_request(
        auth, "GET", "http://web.lab/a", "web.lab", [("Host", "web.lab"), ("Cookie", f"s={ph}")], b"",
    )
    assert dec_ok.allowed and ("Cookie", "s=ORIGIN_BOUND_TOK_77") in hdrs_ok

    # Different target origin leaves placeholder intact
    sid2 = running(world, "ana", tool="http_request", targets=["10.0.0.6"])
    run2 = tool_runs.submit(world.core, world.actor("ana"), sid2, "http_request",
                            {"targets": ["10.0.0.6"], "path": "/"}, resolver=NO_DNS)
    auth2 = _auth(world.core.settings.signing_secret(), run2.id)
    dec2, hdrs2, _ = gate.check_request(
        auth2, "GET", "http://10.0.0.6/b", "10.0.0.6", [("Host", "10.0.0.6"), ("Cookie", f"s={ph}")], b"",
    )
    assert dec2.allowed and ("Cookie", f"s={ph}") in hdrs2

    # Unchanged vault skips redundant disk save in AutoPwnAddon
    saves: list[str] = []

    class SpyStore:
        def path_for(self, s_id):
            return world.core.settings.data_dir / "vaults" / f"{s_id}.enc"

        def load(self, _s_id):
            return v

        def save(self, s_id, _v):
            saves.append(s_id)

    addon = AutoPwnAddon(gate, vault_store=SpyStore())
    addon._session_vault(sid)
    addon.persist_session_vault(sid)
    addon.persist_session_vault(sid)
    assert len(saves) <= 1


def test_addon_rejects_smuggling_strips_hop_by_hop_and_recomputes_cl(world, monkeypatch):
    _install_fake_mitmproxy(monkeypatch)
    sid = running(world, "ana", tool="http_request", targets=["10.0.0.5"])
    run = tool_runs.submit(world.core, world.actor("ana"), sid, "http_request",
                           {"targets": ["10.0.0.5"], "path": "/"}, resolver=NO_DNS)
    auth = _auth(world.core.settings.signing_secret(), run.id)
    addon = AutoPwnAddon(ProxyGate(world.core, resolver=NO_DNS))

    # 1. Dual Transfer-Encoding + Content-Length on H1 -> 400 + Connection: close
    f_dual = _FakeFlow(_FakeRequest(
        "POST", "http://web.lab/s", "web.lab",
        [("Proxy-Authorization", auth), ("Host", "web.lab"),
         ("Transfer-Encoding", "chunked"), ("Content-Length", "5")],
        b"hello",
    ))
    f_dual.request.http_version = "HTTP/1.1"
    asyncio.run(addon.request(f_dual))
    assert f_dual.response is not None and f_dual.response.status_code == 400
    assert f_dual.response.headers.get("Connection").lower() == "close"

    # 2. Non-final chunked encoding on H1 -> 400 + Connection: close
    f_nonfinal = _FakeFlow(_FakeRequest(
        "POST", "http://web.lab/s", "web.lab",
        [("Proxy-Authorization", auth), ("Host", "web.lab"),
         ("Transfer-Encoding", "chunked, gzip")],
        b"hello",
    ))
    f_nonfinal.request.http_version = "HTTP/1.1"
    asyncio.run(addon.request(f_nonfinal))
    assert f_nonfinal.response is not None and f_nonfinal.response.status_code == 400
    assert f_nonfinal.response.headers.get("Connection").lower() == "close"

    # 3. Valid rewrite strips TE & RFC 9113 hop-by-hop headers, deduplicates CL, recomputes wire length
    body = "héllo".encode()  # 6 bytes, not 5 chars
    f_clean = _FakeFlow(_FakeRequest(
        "POST", "http://web.lab/ok", "web.lab",
        [("Proxy-Authorization", auth), ("Host", "web.lab"),
         ("Transfer-Encoding", "chunked"),
         ("Connection", "keep-alive"), ("Keep-Alive", "timeout=5"),
         ("Proxy-Connection", "keep-alive"), ("Upgrade", "h2c"),
         ("Content-Length", "999"), ("Content-Length", "1")],
        body,
    ))
    f_clean.request.http_version = "HTTP/2.0"
    asyncio.run(addon.request(f_clean))
    assert f_clean.response is None
    names = [k.decode("latin-1").lower() for k, _ in f_clean.request.headers.fields]
    for forbidden in ("transfer-encoding", "connection", "keep-alive", "proxy-connection", "upgrade"):
        assert forbidden not in names
    cl_vals = [v.decode("latin-1") for k, v in f_clean.request.headers.fields if k.decode("latin-1").lower() == "content-length"]
    assert cl_vals == [str(len(body))]


def test_addon_prunes_vault_saved_len_and_locks_minimal_tunnels(world, monkeypatch):
    from autopwn.db.tables import AgentSession
    from autopwn.domain.vault import Vault

    _install_fake_mitmproxy(monkeypatch)
    gate = ProxyGate(world.core, resolver=NO_DNS)
    addon = AutoPwnAddon(gate, max_vaults=2, max_tunnels=2, cache_ttl_s=10.0)
    assert hasattr(addon, "_tunnel_lock")

    # Populate 3 vaults; LRU eviction must also prune _vault_saved_len
    for sid in ("s1", "s2", "s3"):
        addon._vaults[sid] = (Vault(), 100.0)
        addon._vault_mtimes[sid] = (1, 1)
        addon._vault_saved_len[sid] = 3
    with addon._vault_lock:
        addon._prune_vaults_locked(100.0)
    assert "s1" not in addon._vaults and "s1" not in addon._vault_saved_len

    # TTL eviction must also prune _vault_saved_len
    with addon._vault_lock:
        addon._prune_vaults_locked(200.0)
    assert addon._vaults == {} and addon._vault_saved_len == {}

    # Non-string conn.id must NOT fall back to id(conn)
    f_noid = _FakeFlow(_FakeRequest("GET", "http://web.lab/", "web.lab", []), client_conn=types.SimpleNamespace())
    assert addon._conn_key(f_noid) == ""

    # _tunnels stores (run_id, ts) only (2-tuple) and pops dead session.* entry when session is inactive
    sid = running(world, "ana", tool="http_request", targets=["10.0.0.5"])
    run_key = f"{proxy_svc.SESSION_RUN_PREFIX}{sid}"
    addon._set_tunnel("dead-conn", run_key, None)  # type: ignore[arg-type]
    assert len(addon._tunnels["dead-conn"]) == 2
    assert addon._tunnels["dead-conn"][0] == run_key
    world.change(AgentSession, sid, status="idle")
    f_dead = _FakeFlow(_FakeRequest("GET", "https://web.lab/", "web.lab", [("Host", "web.lab")]),
                       client_conn=types.SimpleNamespace(id="dead-conn"))
    asyncio.run(addon.request(f_dead))
    assert f_dead.response is not None and f_dead.response.status_code == 403
    assert "dead-conn" not in addon._tunnels


def test_addon_saves_vault_off_event_loop_and_survives_lock_timeout(world, monkeypatch):
    from autopwn.domain.vault import Vault
    from autopwn.services.errors import Conflict

    _install_fake_mitmproxy(monkeypatch)
    sid = running(world, "ana", tool="http_request", targets=["10.0.0.5"])
    run = tool_runs.submit(world.core, world.actor("ana"), sid, "http_request",
                           {"targets": ["10.0.0.5"], "path": "/"}, resolver=NO_DNS)
    auth = _auth(world.core.settings.signing_secret(), run.id)
    loop_thread_id: list[int] = []
    save_threads: list[int] = []
    attempts = 0
    saved_vaults: list[Vault] = []

    class ContendedStore:
        def path_for(self, s_id):
            return world.core.settings.data_dir / "vaults" / f"{s_id}.enc"

        def load(self, _s_id):
            return Vault()

        def save(self, _s_id, v):
            nonlocal attempts
            attempts += 1
            save_threads.append(threading.get_ident())
            if attempts == 1:
                raise Conflict("resource busy", "lock_timeout")
            saved_vaults.append(v)
            return v

    addon = AutoPwnAddon(ProxyGate(world.core, resolver=NO_DNS), vault_store=ContendedStore())

    async def _run_two_responses():
        loop_thread_id.append(threading.get_ident())
        for path in ("/one", "/two"):
            f = _FakeFlow(_FakeRequest("GET", f"http://web.lab{path}", "web.lab",
                                       [("Proxy-Authorization", auth), ("Host", "web.lab")]))
            await addon.request(f)
            f.response = types.SimpleNamespace(
                status_code=200,
                headers=_FakeHeaders([("Set-Cookie", "jwt=secret-retry-token-8888; HttpOnly")]),
                raw_content=b"ok",
            )
            await addon.response(f)

    asyncio.run(_run_two_responses())
    assert attempts == 2
    assert len(loop_thread_id) == 1
    assert all(tid != loop_thread_id[0] for tid in save_threads)
    # First save hit lock_timeout, kept secret in memory, and second turn retried and succeeded!
    assert len(saved_vaults) == 1
    assert "secret-retry-token-8888" not in saved_vaults[0].redact("secret-retry-token-8888")


def test_compose_proxy_mounts_evidence_volume_and_sets_env():
    from pathlib import Path

    compose = Path(__file__).resolve().parents[2] / "deploy" / "server" / "compose.yaml"
    text = compose.read_text(encoding="utf-8")
    _, _, rest = text.partition("\n  proxy:\n")
    proxy_block = rest.split("\n  browser:\n", 1)[0]
    assert "AUTOPWN_EVIDENCE_DIR: /data/evidence" in proxy_block
    assert "- autopwn_evidence:/data/evidence" in proxy_block


def test_store_body_decompresses_safely_bounds_bombs_and_preserves_binary(world):
    import gzip
    import zlib

    sid = running(world, "ana", tool="http_request", targets=["10.0.0.5"])
    run = tool_runs.submit(world.core, world.actor("ana"), sid, "http_request",
                           {"targets": ["10.0.0.5"], "path": "/"}, resolver=NO_DNS)
    ctx = proxy_svc.lookup_run(world.core, run.id)
    assert ctx is not None

    # 1. gzip request & response bodies are decompressed and scrubbed before FileStore
    gz_req = gzip.compress(b'{"token":"gzip-req-secret-11111"}')
    gz_resp = gzip.compress(b"Authorization: Bearer gzip-resp-secret-22222\r\nok")
    fid_gz = proxy_svc.record_flow(
        world.core, ctx, method="POST", url="http://10.0.0.5/gz", host="10.0.0.5", ip="10.0.0.5", status=200,
        req_headers=[("Content-Encoding", "gzip")], resp_headers=[("Content-Encoding", "gzip")],
        req_body=gz_req, resp_body=gz_resp, verdict="allowed",
    )
    with world.core.db.session() as s:
        row_gz = s.get(HttpFlow, fid_gz)
        stored_req = world.core.files.read(row_gz.req_body_ref)
        stored_resp = world.core.files.read(row_gz.resp_body_ref)
        assert b"gzip-req-secret-11111" not in stored_req and b"token" in stored_req
        assert b"gzip-resp-secret-22222" not in stored_resp and b"ok" in stored_resp
        assert row_gz.meta == {}

    # 2. deflate (zlib and raw) bodies are decompressed and scrubbed
    comp_raw = zlib.compressobj(wbits=-zlib.MAX_WBITS)
    raw_deflate = comp_raw.compress(b"password=raw-deflate-secret-33333") + comp_raw.flush()
    zlib_deflate = zlib.compress(b"password=zlib-deflate-secret-44444")
    fid_def = proxy_svc.record_flow(
        world.core, ctx, method="POST", url="http://10.0.0.5/def", host="10.0.0.5", ip="10.0.0.5", status=200,
        req_headers=[("Content-Encoding", "deflate")], resp_headers=[("Content-Encoding", "deflate")],
        req_body=zlib_deflate, resp_body=raw_deflate, verdict="allowed",
    )
    with world.core.db.session() as s:
        row_def = s.get(HttpFlow, fid_def)
        assert b"zlib-deflate-secret-44444" not in world.core.files.read(row_def.req_body_ref)
        assert b"raw-deflate-secret-33333" not in world.core.files.read(row_def.resp_body_ref)

    # 3. gzip bomb is strictly bounded to MAX_BODY_BYTES and flagged truncated
    bomb = gzip.compress(b"A" * (proxy_svc.MAX_BODY_BYTES * 8))
    fid_bomb = proxy_svc.record_flow(
        world.core, ctx, method="GET", url="http://10.0.0.5/bomb", host="10.0.0.5", ip="10.0.0.5", status=200,
        req_headers=[], resp_headers=[("Content-Encoding", "gzip")], req_body=b"", resp_body=bomb, verdict="allowed",
    )
    with world.core.db.session() as s:
        row_bomb = s.get(HttpFlow, fid_bomb)
        assert len(world.core.files.read(row_bomb.resp_body_ref)) == proxy_svc.MAX_BODY_BYTES
        assert row_bomb.meta.get("resp_body_truncated") is True

    # 4. Corrupt/unsupported/stacked encodings never store raw unredacted compressed bytes
    fid_bad = proxy_svc.record_flow(
        world.core, ctx, method="GET", url="http://10.0.0.5/bad", host="10.0.0.5", ip="10.0.0.5", status=200,
        req_headers=[("Content-Encoding", "gzip, gzip, gzip, gzip")],
        resp_headers=[("Content-Encoding", "unknown-codec")],
        req_body=b"secret-stacked", resp_body=b"secret-unknown", verdict="allowed",
    )
    with world.core.db.session() as s:
        row_bad = s.get(HttpFlow, fid_bad)
        assert b"secret-stacked" not in world.core.files.read(row_bad.req_body_ref)
        assert b"secret-unknown" not in world.core.files.read(row_bad.resp_body_ref)
        assert row_bad.meta.get("req_body_encoding_error") == "too_many_encodings"
        assert row_bad.meta.get("resp_body_encoding_error") == "unsupported:unknown-codec"

    # 5. Binary body with no secrets preserves exact raw bytes (no U+FFFD corruption)
    binary = b"\x89PNG\r\n\x1a\n\xff\xfe\x00\x01\x80\xc3\xfe\xff"
    fid_bin = proxy_svc.record_flow(
        world.core, ctx, method="GET", url="http://10.0.0.5/img.png", host="10.0.0.5", ip="10.0.0.5", status=200,
        req_headers=[], resp_headers=[("Content-Type", "image/png")], req_body=b"", resp_body=binary, verdict="allowed",
    )
    with world.core.db.session() as s:
        row_bin = s.get(HttpFlow, fid_bin)
        stored_bin = world.core.files.read(row_bin.resp_body_ref)
        assert stored_bin == binary
        assert b"\xef\xbf\xbd" not in stored_bin


def test_addon_uses_vault_store_from_core_with_redis(world):
    addon = AutoPwnAddon(ProxyGate(world.core, resolver=NO_DNS))
    assert addon._vault_store is not None
    assert addon._vault_store._redis is world.core.redis


def test_proxy_lookup_run_enforces_effective_permission_overrides(world):
    from autopwn.db.tables import ScanRow
    from autopwn.services import permissions

    sid = running(world, "ana", tool="http_request", targets=["10.0.0.5"])
    run = tool_runs.submit(world.core, world.actor("ana"), sid, "http_request",
                           {"targets": ["10.0.0.5"], "path": "/"}, resolver=NO_DNS)
    assert proxy_svc.lookup_run(world.core, run.id) is not None

    root = world.actor("root")
    permissions.set_user_permission(world.core, root, "ana", "tools.http_craft", effect="deny")
    assert proxy_svc.lookup_run(world.core, run.id) is None

    permissions.clear_user_permission(world.core, root, "ana", "tools.http_craft")
    assert proxy_svc.lookup_run(world.core, run.id) is not None

    permissions.set_user_permission(world.core, root, "ana", "agent.chat", effect="deny")
    assert proxy_svc.lookup_run(world.core, run.id) is None
    permissions.clear_user_permission(world.core, root, "ana", "agent.chat")

    with world.core.db.session() as s:
        s.add(ScanRow(id="scan-ov", lab_id="web", requested_by="sam", status="running",
                      targets_requested=["10.0.0.5"], targets_resolved={"10.0.0.5": ["10.0.0.5"]}))
    assert proxy_svc.lookup_run(world.core, "scan-ov") is not None
    permissions.set_user_permission(world.core, root, "sam", "scans.start", effect="deny")
    assert proxy_svc.lookup_run(world.core, "scan-ov") is None


def test_cold_import_permissions_before_audit_and_proxy():
    import subprocess

    proc = subprocess.run(
        [sys.executable, "-c", "import autopwn.services.permissions, autopwn.services.audit, autopwn.services.proxy"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr


def test_addon_fails_closed_502_on_unexpected_gate_exception(world, monkeypatch):
    _install_fake_mitmproxy(monkeypatch)
    gate = ProxyGate(world.core, resolver=NO_DNS)

    def _boom(*_args, **_kwargs):
        raise RuntimeError("boom")

    monkeypatch.setattr(gate, "check_request", _boom)
    addon = AutoPwnAddon(gate)

    f_conn = _FakeFlow(_FakeRequest("CONNECT", "https://web.lab:443", "web.lab", []))
    asyncio.run(addon.http_connect(f_conn))
    assert f_conn.response is not None and f_conn.response.status_code == 502

    f_req = _FakeFlow(_FakeRequest("GET", "http://web.lab/", "web.lab", [("Host", "web.lab")]))
    asyncio.run(addon.request(f_req))
    assert f_req.response is not None and f_req.response.status_code == 502
    assert f_req.metadata["autopwn_decision"].allowed is False
    assert f_req.metadata["autopwn_decision"].status_code == 502
