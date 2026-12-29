"""ProxyGate and mitmproxy addon tests (T11.1, A2, A4, G27, N3, N5)."""
from __future__ import annotations

import asyncio
import base64

from sqlalchemy import select

from autopwn import cli
from autopwn.db.tables import HttpFlow, ToolRun
from autopwn.domain.vault import Vault
from autopwn.proxy.addon import AutoPwnAddon
from autopwn.proxy.gate import ProxyGate
from autopwn.services import proxy as proxy_svc
from autopwn.services import tool_runs
from tests.services.test_agent import NO_DNS, running


def _auth_header(secret: str, run_id: str) -> str:
    user, mac = proxy_svc.credentials(secret, run_id)
    return "Basic " + base64.b64encode(f"{user}:{mac}".encode()).decode()


def _make_run(world, who="ana", targets=None):
    targets = targets or ["10.0.0.5"]
    sid = running(world, who, tool="http_request", targets=targets)
    return sid, tool_runs.submit(world.core, world.actor(who), sid, "http_request",
                                 {"targets": targets, "path": "/"}, resolver=NO_DNS)


def test_missing_or_bad_proxy_auth_returns_407(world):
    gate = ProxyGate(world.core, resolver=NO_DNS)
    dec, _, _ = gate.check_request("", "GET", "http://10.0.0.5/", "10.0.0.5", [], b"")
    assert not dec.allowed and dec.status_code == 407
    dec2, _, _ = gate.check_request("Basic ZmFrZTpiYWQ=", "GET", "http://10.0.0.5/", "10.0.0.5", [], b"")
    assert not dec2.allowed and dec2.status_code == 407


def test_out_of_scope_ip_returns_403_and_records_denied_flow(world):
    sid, run = _make_run(world, "ana")
    auth = _auth_header(world.core.settings.signing_secret(), run.id)
    gate = ProxyGate(world.core, resolver=NO_DNS)

    # 10.0.0.7 is inside lab scope 10.0.0.0/24 but outside ana's slice [10.0.0.5, 10.0.0.6]
    dec, _, _ = gate.check_request(auth, "GET", "http://10.0.0.7/secret", "10.0.0.7",
                                   [("Proxy-Authorization", auth), ("Host", "10.0.0.7")], b"")
    assert not dec.allowed and dec.status_code == 403
    with world.core.db.session() as s:
        row = s.scalars(select(HttpFlow).where(HttpFlow.session_id == sid)).one()
        assert row.verdict == "denied" and row.ip == "10.0.0.7" and row.status == 403
        assert "proxy-authorization" not in row.req_headers


def test_hostname_resolving_to_excluded_or_mixed_ips_denied_403(world):
    sid, run = _make_run(world, "ana")
    auth = _auth_header(world.core.settings.signing_secret(), run.id)

    # Lab hosts table maps router.lab -> 10.0.0.1 (explicitly in out_of_scope)
    gate = ProxyGate(world.core, resolver=NO_DNS)
    dec, _, _ = gate.check_request(auth, "GET", "http://router.lab/", "router.lab", [], b"")
    assert not dec.allowed and dec.status_code == 403

    # Multi-A-record DNS rebinding: one IP in-scope, one IP excluded -> must deny (Review Focus #2)
    mixed_dns = lambda name: ["10.0.0.5", "10.0.0.1"] if name == "dual.lab" else []  # noqa: E731
    gate_dual = ProxyGate(world.core, resolver=mixed_dns)
    dec2, _, _ = gate_dual.check_request(auth, "GET", "http://dual.lab/", "dual.lab", [], b"")
    assert not dec2.allowed and dec2.status_code == 403
    with world.core.db.session() as s:
        denied = s.scalars(select(HttpFlow).where(HttpFlow.session_id == sid, HttpFlow.verdict == "denied")).all()
        assert len(denied) == 2


def test_redirect_to_out_of_scope_or_loopback_denied_403(world):
    sid, run = _make_run(world, "ana")
    auth = _auth_header(world.core.settings.signing_secret(), run.id)
    gate = ProxyGate(world.core, resolver=lambda h: ["93.184.216.34"] if h == "evil.example" else [])

    # Step 1: initial in-scope request allowed (returns 302 to loopback/external)
    dec1, out_hdrs, _ = gate.check_request(auth, "GET", "http://web.lab/go", "web.lab", [("Host", "web.lab")], b"")
    assert dec1.allowed and dec1.ip == "10.0.0.5"
    gate.record_response(dec1, method="GET", url="http://web.lab/go", host="web.lab",
                         status=302, req_headers=out_hdrs,
                         resp_headers=[("Location", "http://127.0.0.1/admin")],
                         req_body=b"", resp_body=b"", duration_ms=10)

    # Step 2: redirected request to 127.0.0.1 and to external host both denied 403 (A4, G27)
    dec2, _, _ = gate.check_request(auth, "GET", "http://127.0.0.1/admin", "127.0.0.1", [], b"")
    dec3, _, _ = gate.check_request(auth, "GET", "http://evil.example/", "evil.example", [], b"")
    assert not dec2.allowed and dec2.status_code == 403
    assert not dec3.allowed and dec3.status_code == 403


def test_in_scope_request_injects_vault_at_egress_and_scrubs_recorded_flow(world):
    sid, run = _make_run(world, "ana")
    auth = _auth_header(world.core.settings.signing_secret(), run.id)
    vault = Vault()
    placeholder = vault.tokenize("real-session-cookie-9999", kind="cookie")

    gate = ProxyGate(world.core, resolver=NO_DNS, vault_for=lambda _sid: vault)
    dec, egress_hdrs, egress_body = gate.check_request(
        auth, "POST", "http://web.lab/api", "web.lab",
        [("Host", "web.lab"), ("Cookie", f"sid={placeholder}"), ("Proxy-Authorization", auth)],
        f"token={placeholder}".encode(),
    )
    assert dec.allowed and dec.ip == "10.0.0.5"
    # Egress has real secret injected and Proxy-Authorization stripped
    hdr_dict = dict((k.lower(), v) for k, v in egress_hdrs)
    assert "real-session-cookie-9999" in hdr_dict["cookie"]
    assert "proxy-authorization" not in hdr_dict
    assert b"real-session-cookie-9999" in egress_body

    # Response recording scrubs both the injected cookie and any returned Set-Cookie (N5)
    flow_id = gate.record_response(
        dec, method="POST", url="http://web.lab/api", host="web.lab",
        status=200, req_headers=egress_hdrs,
        resp_headers=[("Content-Type", "application/json"), ("Set-Cookie", "jwt=returned-secret-55555; HttpOnly")],
        req_body=egress_body, resp_body=b'{"ok":true}', duration_ms=15,
    )
    with world.core.db.session() as s:
        row = s.scalars(select(HttpFlow).where(HttpFlow.id == flow_id)).one()
        assert row.verdict == "allowed" and row.status == 200
        assert "real-session-cookie-9999" not in str(row.req_headers)
        assert "returned-secret-55555" not in str(row.resp_headers)
        assert b"real-session-cookie-9999" not in world.core.files.read(row.req_body_ref)


def test_cli_exposes_proxy_command():
    args = cli._parser().parse_args(["proxy"])
    assert callable(args.run)


class _FakeHeaders:
    def __init__(self, pairs: list[tuple[str, str]]):
        self._pairs = list(pairs)

    @property
    def fields(self) -> list[tuple[bytes, bytes]]:
        return [(k.encode("latin-1"), v.encode("latin-1")) for k, v in self._pairs]

    def get(self, key: str, default: str = "") -> str:
        low = key.lower()
        for k, v in self._pairs:
            if k.lower() == low:
                return v
        return default

    def clear(self) -> None:
        self._pairs.clear()

    def add(self, k: str, v: str) -> None:
        self._pairs.append((k, v))

    def __setitem__(self, k: str, v: str) -> None:
        low = k.lower()
        self._pairs = [(ek, ev) for ek, ev in self._pairs if ek.lower() != low]
        self._pairs.append((k, v))


class _FakeFlow:
    def __init__(self, method: str, url: str, host: str, headers: list[tuple[str, str]], conn_id: str = "c1"):
        self.client_conn = type("Conn", (), {"id": conn_id})()
        self.request = type(
            "Req", (),
            {"method": method, "pretty_url": url, "host": host, "headers": _FakeHeaders(headers), "raw_content": b""},
        )()
        self.response = None
        self.metadata: dict = {}


def test_addon_handles_none_vault_for_and_bounds_caches(world):
    gate = ProxyGate(world.core, resolver=NO_DNS)
    gate.vault_for = None  # type: ignore[assignment]
    addon = AutoPwnAddon(gate, max_vaults=2, max_tunnels=2)
    assert addon.gate.vault_for("sess-1") is not None
    assert addon.gate.vault_for("sess-2") is not None
    assert addon.gate.vault_for("sess-3") is not None
    assert len(addon._vaults) == 2
    assert "sess-1" not in addon._vaults


def test_session_https_tunnel_revalidates_per_request_and_fails_closed_when_idle(world):
    core = world.core
    sid = running(world, "ana", tool="http_request", targets=["10.0.0.5"])
    with core.db.session() as s:
        r1 = ToolRun(
            lab_id="web", owner_id="ana", session_id=sid, task_ref="t1",
            tool="browser_session", args={"action": "navigate", "url": "https://web.lab/"},
            klass="touch", queue="browser", status="running", created_at=1.0, started_at=1.0,
        )
        s.add(r1)
        s.flush()
        r1_id = r1.id

    gate = ProxyGate(core, resolver=NO_DNS)
    addon = AutoPwnAddon(gate)
    denied_codes: list[int] = []
    addon._deny = lambda flow, dec: denied_codes.append(dec.status_code)  # type: ignore[method-assign]

    auth = _auth_header(core.settings.signing_secret(), f"{proxy_svc.SESSION_RUN_PREFIX}{sid}")
    connect_flow = _FakeFlow(
        "CONNECT", "https://web.lab:443", "web.lab",
        [("Proxy-Authorization", auth), ("Host", "web.lab")], conn_id="tls-1",
    )
    asyncio.run(addon.http_connect(connect_flow))
    assert denied_codes == []
    assert "tls-1" in addon._tunnels

    # Inner HTTPS request #1 attributes to active r1_id.
    inner1 = _FakeFlow("GET", "https://web.lab/app", "web.lab", [("Host", "web.lab")], conn_id="tls-1")
    asyncio.run(addon.request(inner1))
    dec1 = inner1.metadata["autopwn_decision"]
    assert dec1.allowed and dec1.ctx.tool_run_id == r1_id

    # Mark r1 completed: idle keep-alive tunnel MUST fail closed 403!
    with core.db.session() as s:
        s.get(ToolRun, r1_id).status = "completed"

    inner_idle = _FakeFlow("GET", "https://web.lab/beacon", "web.lab", [("Host", "web.lab")], conn_id="tls-1")
    asyncio.run(addon.request(inner_idle))
    assert not inner_idle.metadata["autopwn_decision"].allowed
    assert inner_idle.metadata["autopwn_decision"].status_code == 403
    assert denied_codes == [403]

    # Start r2 on the same session: reused tunnel attributes to r2_id (never stale r1_id!).
    with core.db.session() as s:
        r2 = ToolRun(
            lab_id="web", owner_id="ana", session_id=sid, task_ref="t2",
            tool="browser_act", args={"action": "click", "ref": "@e1"},
            klass="touch", queue="browser", status="running", created_at=2.0, started_at=2.0,
        )
        s.add(r2)
        s.flush()
        r2_id = r2.id

    inner2 = _FakeFlow("POST", "https://web.lab/api/save", "web.lab", [("Host", "web.lab")], conn_id="tls-1")
    asyncio.run(addon.request(inner2))
    dec2 = inner2.metadata["autopwn_decision"]
    assert dec2.allowed and dec2.ctx.tool_run_id == r2_id


def test_gate_uses_canonical_origin_with_host_port_ipv6_and_userinfo_reject(world):
    sid, run = _make_run(world, "ana")
    auth = _auth_header(world.core.settings.signing_secret(), run.id)
    vault = Vault()
    ph_8443 = vault.tokenize("SECRET_PORT_8443", kind="cookie", origin="https://web.lab:8443")
    ph_80 = vault.tokenize("SECRET_PORT_80", kind="cookie", origin="http://web.lab:80")
    ph_v6 = vault.tokenize("SECRET_V6", kind="cookie", origin="http://[2001:db8::1]:8080")
    gate = ProxyGate(world.core, resolver=NO_DNS, vault_for=lambda _sid: vault)

    # Host carries :8443 while url omits explicit port -> must match https://web.lab:8443
    dec, hdrs, _ = gate.check_request(
        auth, "GET", "https://web.lab/a", "web.lab:8443",
        [("Host", "web.lab:8443"), ("Cookie", f"a={ph_8443}")], b"",
    )
    assert dec.allowed and ("Cookie", "a=SECRET_PORT_8443") in hdrs

    # Default :80 port omitted matches canonical origin http://web.lab
    dec2, hdrs2, _ = gate.check_request(
        auth, "GET", "http://web.lab/a", "web.lab",
        [("Host", "web.lab"), ("Cookie", f"b={ph_80}")], b"",
    )
    assert dec2.allowed and ("Cookie", "b=SECRET_PORT_80") in hdrs2

    # Same host on different non-default port must NOT inject :8443 secret
    dec3, hdrs3, _ = gate.check_request(
        auth, "GET", "https://web.lab/a", "web.lab:9443",
        [("Host", "web.lab:9443"), ("Cookie", f"a={ph_8443}")], b"",
    )
    assert dec3.allowed and ("Cookie", f"a={ph_8443}") in hdrs3

    # Userinfo in URL rejected cleanly with 400
    dec4, _, _ = gate.check_request(
        auth, "GET", "http://user:pass@web.lab/a", "web.lab", [("Host", "web.lab")], b"",
    )
    assert not dec4.allowed and dec4.status_code == 400

    # IPv6 origin helper canonicalizes brackets
    from autopwn.domain.vault import canonical_origin
    assert canonical_origin("http://[2001:0db8::1]:8080/x", "[2001:db8::1]:8080") == "http://[2001:db8::1]:8080"
    assert ph_v6.startswith("«secret:")


def test_record_flow_accepts_origin_and_still_scrubs_all_vaulted_secrets(world):
    sid, run = _make_run(world, "ana")
    ctx = proxy_svc.lookup_run(world.core, run.id)
    assert ctx is not None
    vault = Vault()
    vault.tokenize("CROSS_ORIGIN_SECRET_ABC", kind="cookie", origin="http://other.lab")
    fid = proxy_svc.record_flow(
        world.core, ctx, method="GET", url="http://web.lab/p", host="web.lab", ip="10.0.0.5",
        status=200,
        req_headers=[("X-Leak", "CROSS_ORIGIN_SECRET_ABC")],
        resp_headers=[("Set-Cookie", "sid=NEW_WEB_COOKIE_999; HttpOnly")],
        vault=vault,
        origin="http://web.lab",
    )
    with world.core.db.session() as s:
        row = s.get(HttpFlow, fid)
        assert "CROSS_ORIGIN_SECRET_ABC" not in str(row.req_headers)
        assert "NEW_WEB_COOKIE_999" not in str(row.resp_headers)
    # Newly captured cookie must be origin-bound to http://web.lab
    ph_new = vault.redact("NEW_WEB_COOKIE_999")
    assert vault.inject(ph_new, origin="http://other.lab") == ph_new
    assert vault.inject(ph_new, origin="http://web.lab") == "NEW_WEB_COOKIE_999"


def test_is_blocked_metadata_or_loopback_helper_and_rfc1918_allowed():
    from autopwn.proxy.gate import _is_blocked_metadata_or_loopback

    blocked = (
        "169.254.169.254",
        "169.254.0.1",
        "::ffff:169.254.169.254",
        "127.0.0.1",
        "127.0.0.2",
        "::ffff:127.0.0.1",
        "::ffff:7f00:1",
        "::1",
        "0.0.0.0",
        "0.10.20.30",
        "::ffff:0.0.0.0",
        "::",
        "fe80::1",
        "fe80::abcd:1234",
    )
    for addr in blocked:
        assert _is_blocked_metadata_or_loopback(addr), f"{addr} must be blocked"

    allowed = (
        "172.30.66.10",
        "10.0.0.5",
        "192.168.1.10",
        "93.184.216.34",
        "2001:db8::1",
    )
    for addr in allowed:
        assert _is_blocked_metadata_or_loopback(addr) == "", f"{addr} must not be blocked"


def test_metadata_loopback_unspecified_and_imds_hosts_blocked_even_with_wildcard_scope(world):
    from autopwn.db.tables import Lab, LabAccess

    core = world.core
    sid, tr = _make_run(world, "ana")
    run_id = tr.id
    with core.db.session() as s:
        lab = s.get(Lab, "web")
        assert lab is not None
        lab.scope = {"in_scope": ["0.0.0.0/0", "::/0"], "out_of_scope": []}
        la = s.get(LabAccess, ("web", "ana"))
        assert la is not None
        la.slice = ["0.0.0.0/0", "::/0"]

    auth = _auth_header(core.settings.signing_secret(), run_id)
    dns_map = {
        "rebind-imds.example": ["93.184.216.34", "169.254.169.254"],
        "mapped-v6.example": ["::ffff:169.254.169.254"],
        "mapped-loopback.example": ["::ffff:127.0.0.1"],
    }
    gate = ProxyGate(core, resolver=lambda h: dns_map.get(h, []))

    blocked_targets = [
        ("http://169.254.169.254/latest/meta-data/", "169.254.169.254"),
        ("http://169.254.10.20/", "169.254.10.20"),
        ("http://127.0.0.1/admin", "127.0.0.1"),
        ("http://0.0.0.0/", "0.0.0.0"),
        ("http://0.1.2.3/", "0.1.2.3"),
        ("http://[::1]/", "[::1]"),
        ("http://[::]/", "[::]"),
        ("http://[fe80::1]/", "[fe80::1]"),
        ("http://metadata.google.internal/computeMetadata/v1/", "metadata.google.internal"),
        ("http://METADATA.GOOGLE.INTERNAL./", "METADATA.GOOGLE.INTERNAL."),
        ("http://metadata.google.internal:80/", "metadata.google.internal:80"),
        ("http://metadata.goog/", "metadata.goog"),
        ("http://rebind-imds.example/", "rebind-imds.example"),
        ("http://mapped-v6.example/", "mapped-v6.example"),
        ("http://mapped-loopback.example/", "mapped-loopback.example"),
    ]
    for url, host in blocked_targets:
        dec, _, _ = gate.check_request(auth, "GET", url, host, [("Host", host)], b"")
        assert not dec.allowed and dec.status_code == 403, f"{url} should be denied 403, got {dec}"

    with core.db.session() as s:
        denied = s.scalars(
            select(HttpFlow).where(HttpFlow.session_id == sid, HttpFlow.tool_run_id == run_id, HttpFlow.verdict == "denied")
        ).all()
        assert len(denied) == len(blocked_targets)

    # RFC1918 lab ranges and public targets remain governed strictly by lab.scope
    for url, host in (
        ("http://172.30.66.10/", "172.30.66.10"),
        ("http://10.0.0.5/", "10.0.0.5"),
        ("http://192.168.1.5/", "192.168.1.5"),
        ("http://93.184.216.34/", "93.184.216.34"),
    ):
        dec, _, _ = gate.check_request(auth, "GET", url, host, [("Host", host)], b"")
        assert dec.allowed, f"{url} must remain allowed under wildcard scope, got {dec}"
