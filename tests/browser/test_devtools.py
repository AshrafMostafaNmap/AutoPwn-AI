"""Unit tests for Chrome DevTools ARIA snapshots, CDP initiators, vaulting, and IDOR diffing (T12.2, T12.4)."""
from __future__ import annotations

from typing import Any

from autopwn.browser.devtools import (
    InitiatorTracker,
    canonicalize_url,
    diff_context_results,
    extract_js_surface_deterministic,
    format_aria_snapshot,
    vault_storage,
)
from autopwn.domain.vault import Vault


def test_format_aria_snapshot_compacts_and_caps_at_300():
    raw = [
        {"ref": f"e{i}", "tag": "button", "role": "button", "text": f"Click {i} " + ("x" * 100), "visible": True}
        for i in range(1, 340)
    ]
    snap = format_aria_snapshot(raw, url="http://web.range/app", title="Lab App")
    assert snap["url"] == "http://web.range/app"
    assert snap["title"] == "Lab App"
    assert snap["total"] == 339
    assert snap["truncated"] is True
    assert len(snap["elements"]) == 300
    assert snap["elements"][0]["ref"] == "@e1"
    assert len(snap["elements"][0]["text"]) <= 80


def test_vault_storage_replaces_cookies_and_sensitive_storage_with_placeholders():
    vault = Vault()
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturevalue12345"
    res = vault_storage(
        cookies=[
            {"name": "session_id", "value": "RAW_COOKIE_SECRET_12345", "domain": "web.range", "path": "/", "httpOnly": True, "secure": False, "sameSite": "Lax"},
            {"name": "theme", "value": "dark", "domain": "web.range", "path": "/", "httpOnly": False, "secure": False, "sameSite": "Lax"},
        ],
        local_storage={"auth_token": jwt, "ui_mode": "compact", "api_key": "tok_live_abcdefghijklmnop"},
        session_storage={"csrf": "csrf-secret-value-99999999", "tab": "overview"},
        vault=vault,
    )
    rendered = str(res)
    assert "RAW_COOKIE_SECRET_12345" not in rendered
    assert jwt not in rendered
    assert "tok_live_abcdefghijklmnop" not in rendered
    assert "csrf-secret-value-99999999" not in rendered
    # Every cookie value is tokenized
    assert res["cookies"][0]["value"].startswith("«secret:cookie.")
    assert res["cookies"][0]["httpOnly"] is True
    assert res["cookies"][1]["value"].startswith("«secret:cookie.")
    # Sensitive storage values are tokenized; benign UI preference remains visible
    assert res["localStorage"]["auth_token"].startswith("«secret:storage.")
    assert res["localStorage"]["api_key"].startswith("«secret:storage.")
    assert res["localStorage"]["ui_mode"] == "compact"
    assert res["sessionStorage"]["tab"] == "overview"
    # Vault can inject the real values back for egress
    assert vault.inject(res["cookies"][0]["value"]) == "RAW_COOKIE_SECRET_12345"
    assert vault.inject(res["localStorage"]["auth_token"]) == jwt


def test_cdp_initiator_tracker_maps_script_and_stack_frames():
    tracker = InitiatorTracker()
    tracker.on_request_will_be_sent(
        {
            "requestId": "req-1",
            "request": {"url": "http://web.range/api/users/42", "method": "GET"},
            "initiator": {
                "type": "script",
                "stack": {
                    "callFrames": [
                        {"functionName": "loadProfile", "url": "http://web.range/static/app.js", "lineNumber": 118, "columnNumber": 12},
                        {"functionName": "init", "url": "http://web.range/static/app.js", "lineNumber": 14, "columnNumber": 4},
                    ]
                },
            },
        }
    )
    meta = tracker.for_url("http://web.range/api/users/42")
    assert meta is not None
    assert meta["type"] == "script"
    assert meta["script_url"] == "http://web.range/static/app.js"
    assert meta["line"] == 118
    assert meta["function"] == "loadProfile"
    assert len(meta["stack_top"]) == 2


def test_canonicalize_url_rfc3986_and_initiator_matching():
    assert canonicalize_url("HTTP://WEB.RANGE:80/api/users/#section") == "http://web.range/api/users"
    assert canonicalize_url("https://App.Range:443/?a=1#frag") == "https://app.range/?a=1"
    assert canonicalize_url("http://web.range:8080/api/") == "http://web.range:8080/api"
    assert canonicalize_url("http://web.range") == "http://web.range/"

    tracker = InitiatorTracker()
    tracker.on_request_will_be_sent({
        "request": {"url": "http://WEB.RANGE:80/api/orders/#top"},
        "initiator": {"type": "script", "url": "http://web.range/app.js", "lineNumber": 42},
    })
    hit = tracker.for_url("http://web.range/api/orders")
    assert hit is not None and hit["script_url"] == "http://web.range/app.js"
    tracker.clear()
    assert tracker.for_url("http://web.range/api/orders") is None
    assert tracker.snapshot() == {}


def test_diff_context_results_flags_potential_idor():
    ctx_a = {
        "label": "user_a",
        "status": 200,
        "final_url": "http://web.range/api/orders/101",
        "body": '{"id": 101, "owner": "alice", "total": 99.5, "secret_note": "vip"}',
    }
    ctx_b = {
        "label": "user_b",
        "status": 200,
        "final_url": "http://web.range/api/orders/101",
        "body": '{"id": 101, "owner": "alice", "total": 99.5, "secret_note": "vip"}',
    }
    diff = diff_context_results(ctx_a, ctx_b)
    assert diff["same_status"] is True
    assert diff["same_body"] is True
    assert diff["potential_idor"] is True

    denied = {
        "label": "user_b",
        "status": 403,
        "final_url": "http://web.range/api/orders/101",
        "body": '{"error": "forbidden"}',
    }
    diff_ok = diff_context_results(ctx_a, denied)
    assert diff_ok["same_status"] is False
    assert diff_ok["potential_idor"] is False
    assert "owner" in diff_ok["json_keys_only_a"]


def test_extract_js_surface_deterministic_scrubs_secrets():
    fake_key = "AKIA" + "ABCDEFGHIJKLMNOP"
    surface = extract_js_surface_deterministic(
        "http://web.range/",
        [
            {
                "url": "http://web.range/app.js",
                "body": f'fetch("/api/admin/export"); const k="{fake_key}";\n//# sourceMappingURL=app.js.map',
            }
        ],
    )
    assert "/api/admin/export" in surface["endpoints"]
    assert surface["source_maps"] == [{"script": "http://web.range/app.js", "map": "app.js.map"}]
    assert len(surface["secrets"]) == 1
    assert fake_key not in str(surface)


def test_initiator_tracker_extended_metadata_ws_sse_and_flow_correlation():
    from autopwn.browser.devtools import (
        MAX_NETWORK_META,
        RealtimeEventBuffer,
        correlate_network_with_flows,
    )
    from autopwn.domain.redaction import Redactor

    tracker = InitiatorTracker()
    for i in range(MAX_NETWORK_META + 50):
        tracker.on_request_will_be_sent({
            "requestId": f"req-{i}",
            "request": {"url": f"http://web.range/api/item/{i}", "method": "GET"},
            "type": "XHR",
            "timestamp": 100.0 + i,
            "wallTime": 1700000000.0 + i,
            "initiator": {"type": "script", "url": "http://web.range/app.js", "lineNumber": i},
        })
        tracker.on_response_received({
            "requestId": f"req-{i}",
            "timestamp": 100.2 + i,
            "response": {
                "url": f"http://web.range/api/item/{i}",
                "status": 200,
                "protocol": "h2",
                "mimeType": "application/json",
                "fromServiceWorker": i % 2 == 0,
                "fromDiskCache": i % 3 == 0,
                "timing": {"receiveHeadersEnd": 12.5},
            },
        })
    recent = tracker.recent_requests(limit=600)
    assert len(recent) == MAX_NETWORK_META
    last = recent[-1]
    assert last["resource_type"] == "XHR"
    assert last["initiator"]["type"] == "script"
    assert "receiveHeadersEnd" in last["timing"]
    assert isinstance(last["from_sw"], bool)
    assert isinstance(last["from_cache"], bool)
    assert "body" not in last

    # Passive WS & SSE buffers are bounded and scrub secrets
    vault = Vault()
    secret_tok = vault.tokenize("WS_SECRET_TOKEN_12345", kind="auth", origin="http://web.range")
    red = Redactor(vault)
    rt = RealtimeEventBuffer(redactor=red, max_entries=5)
    for i in range(10):
        rt.on_ws_frame("received", {
            "requestId": "ws-1", "timestamp": float(i),
            "response": {"opcode": 1, "payloadData": f"msg-{i} WS_SECRET_TOKEN_12345"},
        })
        rt.on_ws_frame("sent", {
            "requestId": "ws-1", "timestamp": float(i),
            "response": {"opcode": 1, "payloadData": f"out-{i}"},
        })
        rt.on_sse_message({
            "requestId": "sse-1", "timestamp": float(i),
            "eventName": "tick", "eventId": str(i),
            "data": f"data-{i} WS_SECRET_TOKEN_12345",
        })
    ws_events = rt.ws_frames()
    sse_events = rt.sse_messages()
    assert len(ws_events) == 5
    assert len(sse_events) == 5
    assert "WS_SECRET_TOKEN_12345" not in str(ws_events)
    assert "WS_SECRET_TOKEN_12345" not in str(sse_events)
    assert secret_tok in str(ws_events) or "«secret:" in str(ws_events)

    # Flow correlation matches (canonical_url, method, closest_ts) strictly within tool_run_id
    meta = [
        {"canonical_url": "http://web.range/api/orders", "method": "POST", "ts": 10.0,
         "resource_type": "Fetch", "initiator": {"type": "script", "script_url": "a.js"}, "from_sw": False, "from_cache": False},
        {"canonical_url": "http://web.range/api/orders", "method": "POST", "ts": 25.0,
         "resource_type": "Fetch", "initiator": {"type": "script", "script_url": "b.js"}, "from_sw": True, "from_cache": False},
        {"canonical_url": "http://web.range/api/orders", "method": "GET", "ts": 10.1,
         "resource_type": "XHR", "initiator": {"type": "script", "script_url": "get.js"}, "from_sw": False, "from_cache": True},
    ]
    flows = [
        {"id": 1, "tool_run_id": "run-1", "url": "HTTP://WEB.RANGE:80/api/orders/", "method": "POST", "ts": 24.5, "meta": {}},
        {"id": 2, "tool_run_id": "run-2", "url": "http://web.range/api/orders", "method": "POST", "ts": 10.0, "meta": {}},
    ]
    matched = correlate_network_with_flows(meta, flows, tool_run_id="run-1")
    assert len(matched) == 1
    assert matched[0]["flow_id"] == 1
    assert matched[0]["network"]["initiator"]["script_url"] == "b.js"
    assert matched[0]["network"]["from_sw"] is True


def _make_timeout_cdp(exc: Exception, *, allow_iso: bool = True):
    class _TimeoutCdp:
        def __init__(self):
            self.commands: list[str] = []

        def send(self, method: str, params: dict | None = None) -> dict:
            self.commands.append(method)
            if method == "Page.getFrameTree":
                return {"frameTree": {"frame": {"id": "main-frame"}}}
            if method == "Page.createIsolatedWorld":
                return {"executionContextId": 9} if allow_iso else {}
            if method == "Runtime.evaluate":
                raise exc
            return {}

        def detach(self) -> None:
            pass

    return _TimeoutCdp()


def _make_eval_session(cdp: Any, main_eval_calls: list[str]):
    from autopwn.browser.session import BrowserSession

    class _Page:
        url = "http://10.0.0.5/"

        def on(self, *_a, **_kw):
            pass

        def remove_listener(self, *_a, **_kw):
            pass

        def evaluate(self, expr, arg=None):
            if "indexedDB" in str(expr):
                return {}
            main_eval_calls.append(str(expr))
            return "SHOULD_NOT_RUN"

    class _Ctx:
        def new_cdp_session(self, _page):
            return cdp

        def cookies(self):
            return []

    bs = BrowserSession("ws://b:3000", "http://p:8080", vault=Vault())
    bs._context = _Ctx()
    bs._page = _Page()
    return bs


def test_eval_timeout_terminates_and_never_falls_back_to_main_world_or_misreports_isolated():
    import pytest

    class _PlaywrightTimeout(Exception):
        """Playwright's TimeoutError does not inherit from Python builtin TimeoutError."""

    for exc in (
        TimeoutError("timed out"),
        _PlaywrightTimeout("CDPSession.send: Timeout 500ms exceeded."),
        RuntimeError("Protocol error (Runtime.evaluate): call timed out"),
    ):
        for world in ("main", "isolated"):
            cdp = _make_timeout_cdp(exc)
            main_eval_calls: list[str] = []
            bs = _make_eval_session(cdp, main_eval_calls)
            res = bs.evaluate("while(true){}", world=world, timeout_ms=500)
            assert res["world"] == world
            assert res["result"] is None
            assert res["exception"] == {"text": "evaluation timed out after 500ms"}
            assert "Runtime.terminateExecution" in cdp.commands
            assert main_eval_calls == []

    # Sanity check: unrelated non-timeout failure in isolated world still fails closed
    bs_err = _make_eval_session(_make_timeout_cdp(RuntimeError("x"), allow_iso=False), [])
    with pytest.raises(RuntimeError, match="isolated-world evaluation unavailable"):
        bs_err.evaluate("1+1", world="isolated")


def test_element_styles_enables_css_and_allowlists_css_enable():
    from autopwn.browser import sources
    from autopwn.browser.session import _CDP_ALLOWED_METHODS
    from autopwn.domain.redaction import Redactor

    assert "CSS.enable" in _CDP_ALLOWED_METHODS

    class _StyleCdp:
        def __init__(self):
            self.calls: list[str] = []

        def send(self, method: str, params: dict | None = None) -> dict:
            self.calls.append(method)
            if method == "DOM.getDocument":
                return {"root": {"nodeId": 1}}
            if method == "DOM.querySelector":
                return {"nodeId": 42}
            if method == "CSS.getComputedStyleForNode":
                return {"computedStyle": [{"name": "display", "value": "block"}]}
            if method == "CSS.getMatchedStylesForNode":
                return {"matchedCSSRules": [{"rule": {"selectorList": {"text": "div.app"}, "origin": "regular"}}]}
            if method == "DOM.getBoxModel":
                return {"model": {"width": 100, "height": 50}}
            return {}

    cdp = _StyleCdp()
    out = sources.inspect_element_styles(cdp, "div.app", redactor=Redactor(Vault()))
    assert out["found"] is True
    assert "CSS.enable" in cdp.calls
    assert cdp.calls.index("CSS.enable") < cdp.calls.index("CSS.getComputedStyleForNode")
    assert cdp.calls.index("CSS.enable") < cdp.calls.index("CSS.getMatchedStylesForNode")


def test_sync_cookies_to_vault_skips_benign_and_short_non_auth_cookies():
    from autopwn.browser.session import BrowserSession
    from autopwn.domain.redaction import Redactor

    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.sig123456789"
    high_entropy = "aB3dE6fG9hJ2kL5mN8pQ1rS4tU7v"
    cookies = [
        {"name": "language", "value": "en", "domain": "10.0.0.5"},
        {"name": "lang", "value": "de", "domain": "10.0.0.5"},
        {"name": "locale", "value": "en_US", "domain": "10.0.0.5"},
        {"name": "theme", "value": "dark", "domain": "10.0.0.5"},
        {"name": "cookieconsent_status", "value": "dismiss", "domain": "10.0.0.5"},
        {"name": "currency", "value": "USD", "domain": "10.0.0.5"},
        {"name": "tz", "value": "UTC", "domain": "10.0.0.5"},
        {"name": "timezone", "value": "America/New_York", "domain": "10.0.0.5"},
        {"name": "i18n", "value": "fr-FR", "domain": "10.0.0.5"},
        {"name": "color_mode", "value": "light", "domain": "10.0.0.5"},
        {"name": "pref", "value": "12345", "domain": "10.0.0.5"},
        {"name": "sid", "value": "s9z", "domain": "10.0.0.5"},
        {"name": "theme", "value": jwt, "domain": "10.0.0.5"},
        {"name": "lang", "value": high_entropy, "domain": "10.0.0.5"},
        {"name": "custom_flag", "value": "custom_long_value", "domain": "10.0.0.5"},
    ]

    vault = Vault()
    bs = BrowserSession("ws://b:3000", "http://p:8080", vault=vault)
    bs._context = type("Ctx", (), {"cookies": lambda _self: cookies})()
    bs._page = type("Pg", (), {"url": "http://10.0.0.5/", "evaluate": lambda _self, *_a: {}})()
    bs.sync_cookies_to_vault()

    hints_and_vals = {entry.hint: vault._fernet.decrypt(entry.blob).decode("utf-8") for entry in vault._entries.values()}
    stored_vals = set(hints_and_vals.values())
    for skipped in ("en", "de", "en_US", "dark", "dismiss", "USD", "UTC", "America/New_York", "fr-FR", "light", "12345"):
        assert skipped not in stored_vals, f"should have skipped benign/short cookie value {skipped!r}"
    assert "s9z" in stored_vals
    assert jwt in stored_vals
    assert high_entropy in stored_vals
    assert "custom_long_value" in stored_vals
    assert Redactor(vault).scrub("vendor.js") == "vendor.js"


def test_audit_storage_skips_proxy_error_pages_403_and_407():
    from autopwn.browser import checks
    from autopwn.browser.session import BrowserSession

    assert checks.header_issues("http://10.0.0.5/", {"proxy-authenticate": 'Basic realm="AutoPwn"'}, status=407) == []
    assert checks.header_issues("http://10.0.0.5/", {"server": "mitmproxy"}, status=403) == []
    assert checks.header_issues("http://10.0.0.5/", {"x-autopwn-proxy-error": "denied"}, status=403) == []
    assert checks.header_issues("http://10.0.0.5/", {"content-length": "25"}, status=403) == []
    assert checks.header_issues(
        "http://10.0.0.5/",
        {"content-type": "text/plain"},
        status=403,
        body="10.0.0.99 is not in the lab's scope",
    ) == []
    # Real upstream 403 error page is still audited for missing security headers.
    real_403 = checks.header_issues(
        "http://10.0.0.5/",
        {"content-type": "text/html", "server": "nginx"},
        status=403,
        body="<html><body>Forbidden</body></html>",
    )
    assert any(i.class_id == "security_misconfig" for i in real_403)

    # Verify BrowserSession.audit_storage() wires status and body preview from _on_response.
    bs = BrowserSession("ws://b:3000", "http://p:8080", vault=Vault())
    bs._context = type("Ctx", (), {"cookies": lambda _self: []})()
    bs._page = type("Pg", (), {"url": "http://10.0.0.5/blocked", "evaluate": lambda _self, *_a: {}})()
    req = type("Req", (), {"resource_type": "document", "frame": None})()
    resp_403 = type("Resp", (), {
        "url": "http://10.0.0.5/blocked", "status": 403, "request": req,
        "headers": {"content-length": "23"}, "text": lambda _self: "unknown or inactive run",
    })()
    bs._on_response(resp_403)
    assert bs.audit_storage()["issues"] == []

    bs._page.url = "http://10.0.0.5/unauth"
    resp_407 = type("Resp", (), {
        "url": "http://10.0.0.5/unauth", "status": 407, "request": req,
        "headers": {"Proxy-Authenticate": 'Basic realm="AutoPwn"'},
        "text": lambda _self: "proxy authentication required",
    })()
    bs._on_response(resp_407)
    assert bs.audit_storage()["issues"] == []


def test_list_sources_and_stylesheets_expose_script_id_and_stylesheet_id():
    from autopwn.browser import sources
    from autopwn.domain.redaction import Redactor

    red = Redactor(Vault())
    ext_scripts = {"http://10.0.0.5/app.js": "console.log('app');"}
    inline_scripts = [{"url": "http://10.0.0.5/#inline-1", "body": "window.x = 1;"}]
    inv = sources.inventory_scripts(ext_scripts, inline_scripts, redactor=red)
    assert inv["count"] == 2
    ext_row, inline_row = inv["scripts"]
    assert ext_row["script_id"]
    assert inline_row["script_id"]
    assert ext_row["script_id"] != inline_row["script_id"]
    assert {"url", "inline", "bytes", "source_map_header", "source_map_url", "script_id"} <= set(ext_row)
    read_back = sources.read_script_source(ext_scripts, script_id=ext_row["script_id"], redactor=red)
    assert "console.log('app');" in read_back["text"]

    page = type("Pg", (), {
        "evaluate": lambda _self, _js: [{"id": "0", "url": "http://10.0.0.5/app.css", "inline": False, "disabled": False, "media": ""}],
    })()
    sheets = sources.inventory_stylesheets(page, red)
    assert sheets["count"] == 1
    sheet = sheets["stylesheets"][0]
    assert sheet["id"] == "0"
    assert sheet["stylesheet_id"] == "0"
