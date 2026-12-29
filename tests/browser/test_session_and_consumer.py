"""Tests for remote Playwright BrowserSession, CDP capture, concurrency limiter, and consumer (T12.1, T12.2, T12.4)."""
from __future__ import annotations

import json
import threading
from typing import Any

import pytest

from autopwn.browser.consumer import BrowserBusyError, BrowserLimiter, WarmSessionPool, run_browser_tool
from autopwn.browser.session import BrowserSession, playwright_proxy
from autopwn.db.tables import HttpFlow, ToolRun
from autopwn.domain.vault import Vault
from autopwn.services import agent_sessions
from autopwn.services import proxy as proxy_svc
from autopwn.services.vault_store import VaultStore
from tests.services.test_agent import running


class _FakeCdp:
    def __init__(self):
        self.commands: list[str] = []
        self.handlers: dict[str, list[Any]] = {}

    def send(self, method: str, params: dict | None = None) -> dict:
        self.commands.append(method)
        return {}

    def on(self, event: str, cb: Any) -> None:
        self.handlers.setdefault(event, []).append(cb)

    def detach(self) -> None:
        self.commands.append("__detach__")

    def emit(self, event: str, payload: dict) -> None:
        for cb in self.handlers.get(event, []):
            cb(payload)


class _FakeResponse:
    def __init__(self, url: str, status: int = 200, headers: dict | None = None, body: str = "", rtype: str = "document"):
        self.url = url
        self.status = status
        self.headers = headers or {"content-type": "text/html"}
        self._body = body
        self.request = type("Req", (), {"resource_type": rtype, "method": "GET", "url": url})()

    def text(self) -> str:
        return self._body


class _FakeLocator:
    def __init__(self, selector: str, log: list[tuple[str, Any]]):
        self._sel = selector
        self._log = log

    @property
    def first(self):
        return self

    def click(self, timeout: int = 10_000) -> None:
        self._log.append(("click", self._sel))

    def fill(self, value: str, timeout: int = 10_000) -> None:
        self._log.append(("fill", (self._sel, value)))

    def press(self, key: str, timeout: int = 10_000) -> None:
        self._log.append(("press", (self._sel, key)))

    def select_option(self, value=None, timeout: int = 10_000, label=None) -> None:
        self._log.append(("select", (self._sel, label if label is not None else value)))

    def hover(self, timeout: int = 10_000) -> None:
        self._log.append(("hover", self._sel))

    def scroll_into_view_if_needed(self, timeout: int = 10_000) -> None:
        self._log.append(("scroll_into_view", self._sel))


class _FakePage:
    def __init__(self, cdp: _FakeCdp, log: list[tuple[str, Any]], *, html: str = "<html><body>Hello</body></html>"):
        self.cdp = cdp
        self.log = log
        self.url = "about:blank"
        self._html = html
        self._handlers: dict[str, list[Any]] = {}

    def on(self, event: str, cb: Any) -> None:
        self._handlers.setdefault(event, []).append(cb)

    def emit(self, event: str, payload: Any) -> None:
        for cb in self._handlers.get(event, []):
            cb(payload)

    def goto(self, url: str, *, wait_until: str = "domcontentloaded", timeout: int = 20_000):
        self.url = url
        self.log.append(("goto", url))
        self.cdp.emit("Network.requestWillBeSent", {
            "requestId": "r1",
            "request": {"url": url, "method": "GET"},
            "initiator": {
                "type": "script",
                "stack": {"callFrames": [{"functionName": "nav", "url": f"{url}app.js", "lineNumber": 9, "columnNumber": 2}]},
            },
        })
        resp = _FakeResponse(url, 200, {"content-type": "text/html"}, self._html, "document")
        self.emit("response", resp)
        script_resp = _FakeResponse(
            f"{url.rstrip('/')}/app.js", 200, {"content-type": "application/javascript"},
            'fetch("/api/v1/secret-orders");\n//# sourceMappingURL=app.js.map', "script",
        )
        self.emit("response", script_resp)
        msg = type("Msg", (), {"type": "error", "text": "TypeError at run (/srv/app.js:12)"})()
        self.emit("console", msg)
        return resp

    def title(self) -> str:
        return "Lab Page"

    def content(self) -> str:
        return self._html

    def wait_for_load_state(self, state: str = "domcontentloaded", timeout: int = 5000) -> None:
        return None

    def wait_for_selector(self, selector: str, timeout: int = 10_000) -> None:
        self.log.append(("wait_selector", selector))

    def wait_for_timeout(self, ms: int) -> None:
        self.log.append(("wait_ms", ms))

    def go_back(self, timeout: int = 20_000) -> None:
        self.log.append(("go_back", None))

    def go_forward(self, timeout: int = 20_000) -> None:
        self.log.append(("go_forward", None))

    def reload(self, timeout: int = 20_000) -> None:
        self.log.append(("reload", self.url))

    @property
    def mouse(self):
        page = self

        class _M:
            def wheel(self, dx: int, dy: int) -> None:
                page.log.append(("wheel", (dx, dy)))
        return _M()

    @property
    def keyboard(self):
        page = self

        class _K:
            def press(self, keys: str) -> None:
                page.log.append(("key", keys))
        return _K()

    def route(self, pattern: str, handler: Any) -> None:
        self.log.append(("route", pattern))

    def unroute(self, pattern: str, handler: Any = None) -> None:
        self.log.append(("unroute", pattern))

    def locator(self, selector: str) -> _FakeLocator:
        return _FakeLocator(selector, self.log)

    def evaluate(self, script: str, arg: Any = None) -> Any:
        if "data-autopwn-ref" in script:
            return [{"ref": "e1", "tag": "input", "type": "password", "name": "pw", "text": "", "visible": True},
                    {"ref": "e2", "tag": "button", "type": "submit", "name": "go", "text": "Login", "visible": True}]
        if "SHOW_COMMENT" in script:
            return {"title": "Lab Page", "url": self.url, "forms": [], "comments": ["todo: remove debug"],
                    "links": [self.url], "iframes": [], "meta": [], "inline_scripts": 0,
                    "external_scripts": [f"{self.url.rstrip('/')}/app.js"], "inline_handlers": 0, "html": None}
        if "indexedDB" in script:
            return {"localStorage": {"auth_token": "eyJhbGciOiJIUzI1NiJ9.eyJ1IjoxfQ.sig1234567890", "theme": "dark"},
                    "sessionStorage": {"csrf": "csrf-tok-9999999999"},
                    "indexedDB": [], "cacheStorage": [], "serviceWorkers": [], "manifest": "", "frames": []}
        if "script:not([src])" in script:
            return []
        return {}


class _FakeRoute:
    """A single intercepted request, for exercising BrowserSession._on_route directly."""
    def __init__(self, url: str, headers: dict | None = None, method: str = "GET"):
        self.request = type("Req", (), {"url": url, "headers": headers or {}, "method": method})()
        self.aborted = False
        self.continued = False
        self.continue_kwargs: dict = {}
        self.fulfill_kwargs: dict = {}

    def abort(self, *a: Any, **k: Any) -> None:
        self.aborted = True

    def continue_(self, **k: Any) -> None:
        self.continued = True
        self.continue_kwargs = k

    def fulfill(self, **k: Any) -> None:
        self.fulfill_kwargs = k


class _FakeContext:
    def __init__(self, kwargs: dict, log: list[tuple[str, Any]], html: str = "<html><body>Hello</body></html>"):
        self.kwargs = kwargs
        self.log = log
        self.cdp = _FakeCdp()
        self.page = _FakePage(self.cdp, log, html=html)
        self.closed = False

    def new_page(self) -> _FakePage:
        return self.page

    def new_cdp_session(self, page: _FakePage) -> _FakeCdp:
        return self.cdp

    def cookies(self) -> list[dict]:
        return [{"name": "session_id", "value": "SECRET_COOKIE_XYZ_999", "domain": "10.0.0.5", "path": "/",
                 "httpOnly": False, "secure": False, "sameSite": "None"}]

    def add_cookies(self, cookies: list[dict]) -> None:
        self.log.append(("add_cookies", cookies))

    def storage_state(self) -> dict:
        return {"cookies": self.cookies(), "origins": []}

    def close(self) -> None:
        self.closed = True


class _FakeBrowser:
    def __init__(self, log: list[tuple[str, Any]], html: str = "<html><body>Hello</body></html>"):
        self.log = log
        self.html = html
        self.contexts: list[_FakeContext] = []
        self.closed = False

    def new_context(self, **kwargs: Any) -> _FakeContext:
        ctx = _FakeContext(kwargs, self.log, html=self.html)
        self.contexts.append(ctx)
        return ctx

    def close(self) -> None:
        self.closed = True


class _FakePlaywright:
    def __init__(self, log: list[tuple[str, Any]], html: str = "<html><body>Hello</body></html>"):
        self.log = log
        self.html = html
        self.browser = _FakeBrowser(log, html=html)
        self.connected_ws = ""
        self.chromium = self

    def connect(self, ws_url: str, timeout: int = 15_000) -> _FakeBrowser:
        self.connected_ws = ws_url
        return self.browser

    def stop(self) -> None:
        return None


def test_playwright_proxy_splits_credentials_cleanly():
    cfg = playwright_proxy("http://run-123:deadbeef@proxy:8080")
    assert cfg == {"server": "http://proxy:8080", "username": "run-123", "password": "deadbeef"}
    assert playwright_proxy("http://proxy:8080") == {"server": "http://proxy:8080"}


def test_browser_session_uses_proxy_cdp_and_vault_with_no_in_code_scope_gate():
    log: list[tuple[str, Any]] = []
    fake_pw = _FakePlaywright(log)
    vault = Vault()
    pw_placeholder = vault.tokenize("TopSecretPass!42", kind="password", hint="login")

    with BrowserSession(
        "ws://browser:3000",
        "http://run-1:mac123@proxy:8080",
        vault=vault,
        pw_factory=lambda: fake_pw,
    ) as bs:
        assert fake_pw.connected_ws == "ws://browser:3000"
        assert fake_pw.browser.contexts[0].kwargs["proxy"] == {
            "server": "http://proxy:8080", "username": "run-1", "password": "mac123",
        }
        assert "Network.enable" in fake_pw.browser.contexts[0].cdp.commands
        assert not hasattr(bs, "_route")

        nav = bs.navigate("http://10.0.0.5/")
        assert nav["status"] == 200
        assert nav["snapshot"]["elements"][0]["ref"] == "@e1"
        assert bs.initiators.for_url("http://10.0.0.5/")["script_url"] == "http://10.0.0.5/app.js"

        # Typing a placeholder injects the real secret locally into Playwright without echoing it back
        typed = bs.type_text("@e1", pw_placeholder)
        assert ("fill", ('[data-autopwn-ref="e1"]', "TopSecretPass!42")) in log
        assert "TopSecretPass!42" not in str(typed)

        storage = bs.get_storage()
        assert "SECRET_COOKIE_XYZ_999" not in str(storage)
        assert "eyJhbGciOiJIUzI1NiJ9" not in str(storage)
        assert storage["cookies"][0]["value"].startswith("«secret:cookie.")

        audit = bs.audit_storage()
        assert any(i["class_id"] == "cookie_flags" for i in audit["issues"])
        assert any(i["class_id"] == "sensitive_client_storage" for i in audit["issues"])

        sources = bs.get_sources()
        assert "/api/v1/secret-orders" in sources["endpoints"]
        assert sources["source_maps"] == [{"script": "http://10.0.0.5/app.js", "map": "app.js.map"}]

        console = bs.get_console()
        assert len(console["messages"]) == 1
        assert console["issues"][0]["class_id"] == "info_leak_console"

        # diff_contexts creates two fresh proxied contexts
        diff = bs.diff_contexts("http://10.0.0.5/api/me", headers_a={"Authorization": f"Bearer {pw_placeholder}"})
        assert diff["same_status"] is True
        assert len(fake_pw.browser.contexts) == 3
        for ctx in fake_pw.browser.contexts[1:]:
            assert ctx.kwargs["proxy"]["server"] == "http://proxy:8080"
            assert ctx.closed is True


def test_browser_limiter_enforces_per_user_and_global_caps_and_releases_on_error():
    limiter = BrowserLimiter(redis_client=None, max_global=2, max_per_user=1)
    with limiter.slot("u1"):
        # Same user cannot take a 2nd slot
        with pytest.raises(BrowserBusyError):
            with limiter.slot("u1"):
                pass
        with limiter.slot("u2"):
            # 3rd global user blocked
            with pytest.raises(BrowserBusyError):
                with limiter.slot("u3"):
                    pass
    # Crash inside slot still releases cleanly
    with pytest.raises(RuntimeError, match="boom"):
        with limiter.slot("u1"):
            raise RuntimeError("boom")
    # Slot is immediately reusable after crash
    results: list[str] = []

    def _take():
        with limiter.slot("u1"):
            results.append("ok")

    t = threading.Thread(target=_take)
    t.start()
    t.join()
    assert results == ["ok"]


class _FakeLuaRedis:
    """Simulates Redis eval() for ZSET lease scripts with controllable server clock (ms)."""

    def __init__(self, now_ms: int = 1_000_000):
        self.now_ms = now_ms
        self.zsets: dict[str, dict[str, int]] = {}
        self.scripts: list[str] = []
        self.leases_seen: list[str] = []

    def eval(self, script: str, numkeys: int, *keys_and_args: Any) -> int:
        self.scripts.append(script)
        keys = [str(k) for k in keys_and_args[:numkeys]]
        args = keys_and_args[numkeys:]
        if "ZADD" in script:
            assert "redis.replicate_commands()" not in script
            assert "redis.call('TIME')" in script
            assert "ZREMRANGEBYSCORE" in script
            u_key, g_key = keys
            max_u, max_g, ttl_ms, lease = int(args[0]), int(args[1]), int(args[2]), str(args[3])
            self.leases_seen.append(lease)
            for k in (u_key, g_key):
                z = self.zsets.setdefault(k, {})
                for member in [m for m, exp in z.items() if exp <= self.now_ms]:
                    del z[member]
            if len(self.zsets[u_key]) >= max_u:
                return -1
            if len(self.zsets[g_key]) >= max_g:
                return -2
            exp = self.now_ms + ttl_ms
            self.zsets[u_key][lease] = exp
            self.zsets[g_key][lease] = exp
            return 1
        if "ZREM" in script:
            u_key, g_key = keys
            lease = str(args[0])
            self.zsets.get(u_key, {}).pop(lease, None)
            self.zsets.get(g_key, {}).pop(lease, None)
            return 1
        raise AssertionError(f"unexpected Lua script: {script[:80]}")


def test_browser_limiter_redis_lua_self_heals_oom_lease_without_extending():
    fake = _FakeLuaRedis(now_ms=10_000)
    limiter = BrowserLimiter(redis_client=fake, max_global=2, max_per_user=1, ttl=5)

    # Simulate an OOM-killed worker: enter slot for u1 and never exit context.
    gen = limiter.slot("u1")
    gen.__enter__()
    leaked_lease = fake.leases_seen[-1]
    u1_key = "autopwn:browser:active:user:u1"
    g_key = "autopwn:browser:active:global"
    leaked_exp = fake.zsets[g_key][leaked_lease]
    assert leaked_exp == 15_000

    # At t = 12_000, u2 acquires and releases a slot; u1's leaked lease expiry MUST NOT be extended.
    fake.now_ms = 12_000
    with limiter.slot("u2"):
        assert fake.leases_seen[-1] != leaked_lease
        # Global capacity (2) is full while u1 (leaked) + u2 (active) hold slots.
        with pytest.raises(BrowserBusyError, match="capacity"):
            with limiter.slot("u3"):
                pass
    assert fake.zsets[g_key][leaked_lease] == leaked_exp

    # Still blocked for u1 at t = 14_999.
    fake.now_ms = 14_999
    with pytest.raises(BrowserBusyError, match="user"):
        with limiter.slot("u1"):
            pass

    # At t = 15_000, u1's leaked lease auto-expires and u1 can acquire a fresh slot cleanly.
    fake.now_ms = 15_000
    with limiter.slot("u1"):
        assert len(fake.zsets[u1_key]) == 1
        assert len(fake.zsets[g_key]) == 1
    assert fake.zsets[u1_key] == {}
    assert fake.zsets[g_key] == {}


def test_consumer_spills_large_html_enriches_flows_and_saves_vault(world):
    core = world.core
    # Configure proxy & browser ws URL on settings
    object.__setattr__(core.settings, "proxy_url", "http://proxy:8080")
    object.__setattr__(core.settings, "browser_ws_url", "ws://browser:3000")

    sid = running(world, "ana", tool="http_request", targets=["10.0.0.5"])
    # Create a queued browser ToolRun directly (catalog wiring comes in Task 4)
    with core.db.session() as s:
        run = ToolRun(
            lab_id="web", owner_id="ana", session_id=sid, task_ref="t1",
            tool="browser_session", args={"action": "navigate", "url": "http://10.0.0.5/", "_resolved": ["10.0.0.5"]},
            klass="touch", queue="browser", status="queued", created_at=1.0,
        )
        s.add(run)
        s.flush()
        run_id = run.id
        # Pre-seed a proxy-recorded HttpFlow for this tool_run so consumer enriches its meta with CDP initiator
        flow = HttpFlow(
            lab_id="web", owner_id="ana", session_id=sid, tool_run_id=run_id, ts=1.0,
            method="GET", url="http://10.0.0.5/", host="10.0.0.5", ip="10.0.0.5", status=200,
            verdict="allowed", meta={},
        )
        s.add(flow)
        s.flush()
        flow_id = flow.id

    big_html = "<html><body>" + ("A" * 6000) + "</body></html>"
    fake_pw = _FakePlaywright([], html=big_html)

    status = run_browser_tool(
        core, run_id,
        session_factory=lambda ws, proxy, vault, state: BrowserSession(
            ws, proxy, vault=vault, storage_state=state, pw_factory=lambda: fake_pw,
        ),
    )
    assert status == "completed"

    with core.db.session() as s:
        row = s.get(ToolRun, run_id)
        assert row is not None and row.status == "completed"
        assert len(row.result_ref) == 64  # SHA-256 stored in FileStore (> 4 KB)
        enriched = s.get(HttpFlow, flow_id)
        assert enriched is not None
        assert enriched.meta["initiator"]["script_url"] == "http://10.0.0.5/app.js"

    # Both the compact JSON result artifact AND the spilled raw HTML artifact are authorized for read_artifact
    assert agent_sessions.artifact_allowed(core, world.actor("ana"), sid, row.result_ref)
    stored = json.loads(core.files.read(row.result_ref).decode("utf-8"))
    assert "html_ref" in stored and len(stored["html_ref"]) == 64
    assert agent_sessions.artifact_allowed(core, world.actor("ana"), sid, stored["html_ref"])
    assert "SECRET_COOKIE_XYZ_999" not in json.dumps(stored)

    # VaultStore persisted the session's captured cookie for proxy/agent
    vault = VaultStore(core.settings.data_dir, core.settings.signing_secret()).load(sid)
    assert len(vault) >= 1
    assert proxy_svc.credentials(core.settings.signing_secret(), run_id)[1] not in json.dumps(stored)


def _navigate_run(core, sid, args):
    with core.db.session() as s:
        run = ToolRun(
            lab_id="web", owner_id="ana", session_id=sid, task_ref="t1",
            tool="browser_session", args={"action": "navigate", **args}, klass="touch", queue="browser",
            status="queued", created_at=1.0,
        )
        s.add(run)
        s.flush()
        return run.id


def test_navigate_timeout_gives_an_actionable_error_not_a_bare_timeout(world):
    """A navigation that times out (e.g. an unreachable target) must come back with guidance the agent
    can act on, not just 'TimeoutError: ...', or it retries the identical failing call (live, Dec 17)."""
    core = world.core
    object.__setattr__(core.settings, "proxy_url", "http://proxy:8080")
    object.__setattr__(core.settings, "browser_ws_url", "ws://browser:3000")
    sid = running(world, "ana", tool="http_request", targets=["10.0.0.5"])
    run_id = _navigate_run(core, sid, {"url": "http://10.0.0.5/", "_resolved": ["10.0.0.5"], "wait_until": "networkidle"})

    def factory(ws, proxy, vault, state):
        fake = _FakePlaywright([])
        orig_new_context = fake.browser.new_context

        def new_context(**kw):
            ctx = orig_new_context(**kw)

            def goto(url, *, wait_until="domcontentloaded", timeout=20_000):
                raise Exception(f"Page.goto: Timeout {timeout}ms exceeded.")
            ctx.page.goto = goto
            return ctx
        fake.browser.new_context = new_context
        return BrowserSession(ws, proxy, vault=vault, storage_state=state, pw_factory=lambda: fake)

    assert run_browser_tool(core, run_id, session_factory=factory) == "failed"
    with core.db.session() as s:
        err = (s.get(ToolRun, run_id).error or "").lower()
    assert "timeout" in err  # keeps the underlying cause
    assert "reachable" in err or "wait_until" in err or "timeout_ms" in err  # adds a next step


def test_navigate_passes_timeout_ms_through_to_goto(world):
    """browser_navigate exposes timeout_ms so the agent can wait longer on a slow target."""
    core = world.core
    object.__setattr__(core.settings, "proxy_url", "http://proxy:8080")
    object.__setattr__(core.settings, "browser_ws_url", "ws://browser:3000")
    sid = running(world, "ana", tool="http_request", targets=["10.0.0.5"])
    run_id = _navigate_run(core, sid, {"url": "http://10.0.0.5/", "_resolved": ["10.0.0.5"], "timeout_ms": 5000})
    captured: dict[str, int] = {}

    def factory(ws, proxy, vault, state):
        fake = _FakePlaywright([])
        orig_new_context = fake.browser.new_context

        def new_context(**kw):
            ctx = orig_new_context(**kw)
            orig_goto = ctx.page.goto

            def goto(url, *, wait_until="domcontentloaded", timeout=20_000):
                captured["timeout"] = timeout
                return orig_goto(url, wait_until=wait_until, timeout=timeout)
            ctx.page.goto = goto
            return ctx
        fake.browser.new_context = new_context
        return BrowserSession(ws, proxy, vault=vault, storage_state=state, pw_factory=lambda: fake)

    assert run_browser_tool(core, run_id, session_factory=factory) == "completed"
    assert captured["timeout"] == 5000


def _install_iso_eval(ctx: Any, result_fn: Any) -> None:
    orig_send = ctx.cdp.send

    def _send(method: str, params: dict | None = None) -> dict:
        if method == "Page.getFrameTree":
            return {"frameTree": {"frame": {"id": "main-frame"}}}
        if method == "Page.createIsolatedWorld":
            assert not (params or {}).get("grantUniversalAccess")
            assert not (params or {}).get("grantUniveralAccess")
            return {"executionContextId": 7}
        if method == "Runtime.evaluate":
            expr = str((params or {}).get("expression") or "")
            if "autopwn-mask" in expr or "autopwn-unmask" in expr:
                return {}
            return {"result": {"value": result_fn(expr)}}
        return orig_send(method, params)

    ctx.cdp.send = _send


def test_browser_evaluate_runs_js_and_returns_its_result(world):
    """browser_evaluate executes JS in an isolated world and returns the (scrubbed) result for the agent."""
    core = world.core
    object.__setattr__(core.settings, "proxy_url", "http://proxy:8080")
    object.__setattr__(core.settings, "browser_ws_url", "ws://browser:3000")
    sid = running(world, "ana", tool="http_request", targets=["10.0.0.5"])
    run_id = _navigate_run(core, sid, {"expression": "window.__probe()", "_resolved": ["10.0.0.5"]})
    with core.db.session() as s:
        row = s.get(ToolRun, run_id)
        row.tool = "browser_eval_capture"
        row.args = {**(row.args or {}), "action": "evaluate"}

    def factory(ws, proxy, vault, state):
        fake = _FakePlaywright([])
        orig = fake.browser.new_context

        def new_context(**kw):
            ctx = orig(**kw)
            _install_iso_eval(ctx, lambda _expr: {"title": "OWASP Juice Shop", "count": 3})
            return ctx
        fake.browser.new_context = new_context
        return BrowserSession(ws, proxy, vault=vault, storage_state=state, pw_factory=lambda: fake)

    assert run_browser_tool(core, run_id, session_factory=factory) == "completed"
    with core.db.session() as s:
        row = s.get(ToolRun, run_id)
    stored = json.loads(core.files.read(row.result_ref).decode("utf-8"))
    assert stored["result"]["title"] == "OWASP Juice Shop" and stored["result"]["count"] == 3


def test_browser_set_cookies_adds_them_to_the_context(world):
    """browser_set_cookies writes cookies (secrets resolved from the vault) so the agent can replay a session."""
    core = world.core
    object.__setattr__(core.settings, "proxy_url", "http://proxy:8080")
    object.__setattr__(core.settings, "browser_ws_url", "ws://browser:3000")
    sid = running(world, "ana", tool="http_request", targets=["10.0.0.5"])
    run_id = _navigate_run(core, sid, {"cookies": [{"name": "session", "value": "tok123", "url": "http://10.0.0.5/"}],
                                       "_resolved": ["10.0.0.5"]})
    with core.db.session() as s:
        row = s.get(ToolRun, run_id)
        row.tool = "browser_inspect_storage"
        row.args = {**(row.args or {}), "action": "set_cookie"}
    log: list = []
    assert run_browser_tool(core, run_id, session_factory=lambda ws, proxy, vault, state: BrowserSession(
        ws, proxy, vault=vault, storage_state=state, pw_factory=lambda: _FakePlaywright(log))) == "completed"
    added = [e for e in log if e[0] == "add_cookies"]
    assert added and added[-1][1][0]["name"] == "session"


def test_browser_set_storage_writes_local_and_session_entries(world):
    """browser_set_storage writes localStorage/sessionStorage entries on the page."""
    core = world.core
    object.__setattr__(core.settings, "proxy_url", "http://proxy:8080")
    object.__setattr__(core.settings, "browser_ws_url", "ws://browser:3000")
    sid = running(world, "ana", tool="http_request", targets=["10.0.0.5"])
    run_id = _navigate_run(core, sid, {"local": {"token": "abc"}, "_resolved": ["10.0.0.5"]})
    with core.db.session() as s:
        row = s.get(ToolRun, run_id)
        row.tool = "browser_inspect_storage"
        row.args = {**(row.args or {}), "action": "set_storage"}
    calls: list = []

    def factory(ws, proxy, vault, state):
        fake = _FakePlaywright([])
        orig = fake.browser.new_context

        def new_context(**kw):
            ctx = orig(**kw)
            orig_eval = ctx.page.evaluate

            def ev(expr, arg=None):
                calls.append((expr, arg))
                return orig_eval(expr, arg)
            ctx.page.evaluate = ev
            return ctx
        fake.browser.new_context = new_context
        return BrowserSession(ws, proxy, vault=vault, storage_state=state, pw_factory=lambda: fake)

    assert run_browser_tool(core, run_id, session_factory=factory) == "completed"
    store = [c for c in calls if "setItem" in c[0]]
    assert store and store[0][1]["local"]["token"] == "abc"


def test_browser_network_requests_lists_what_the_page_fetched(world):
    """browser_network_requests surfaces the page's requests (endpoints) so the agent can map the API."""
    core = world.core
    object.__setattr__(core.settings, "proxy_url", "http://proxy:8080")
    object.__setattr__(core.settings, "browser_ws_url", "ws://browser:3000")
    sid = running(world, "ana", tool="http_request", targets=["10.0.0.5"])
    run_id = _navigate_run(core, sid, {"url": "http://10.0.0.5/", "_resolved": ["10.0.0.5"]})
    with core.db.session() as s:
        row = s.get(ToolRun, run_id)
        row.tool = "browser_inspect_network"
        row.args = {**(row.args or {}), "action": "requests"}
    assert run_browser_tool(core, run_id, session_factory=lambda ws, proxy, vault, state: BrowserSession(
        ws, proxy, vault=vault, storage_state=state, pw_factory=lambda: _FakePlaywright([]))) == "completed"
    with core.db.session() as s:
        row = s.get(ToolRun, run_id)
    stored = json.loads(core.files.read(row.result_ref).decode("utf-8"))
    assert stored["schema_version"] == 1 and stored["kind"] == "network"
    urls = " ".join(r["url"] for r in stored["data"]["requests"])
    assert stored["data"]["count"] >= 1 and "app.js" in urls


@pytest.mark.parametrize(("tool", "args", "expect"), [
    ("browser_session", {"action": "history", "direction": "reload"}, "reload"),
    ("browser_act", {"action": "press", "keys": "Enter"}, "key"),
    ("browser_act", {"action": "select", "ref": "e1", "value": "admin"}, "select"),
    ("browser_act", {"action": "hover", "ref": "e1"}, "hover"),
    ("browser_session", {"action": "wait", "ms": 200}, "wait_ms"),
    ("browser_act", {"action": "scroll", "dy": 500}, "wheel"),
])
def test_browser_interaction_primitives_drive_the_page(world, tool, args, expect):
    """wait/scroll/press/select/hover/history each act on the page and return a fresh snapshot."""
    core = world.core
    object.__setattr__(core.settings, "proxy_url", "http://proxy:8080")
    object.__setattr__(core.settings, "browser_ws_url", "ws://browser:3000")
    sid = running(world, "ana", tool="http_request", targets=["10.0.0.5"])
    run_id = _navigate_run(core, sid, {**args, "_resolved": ["10.0.0.5"]})
    with core.db.session() as s:
        row = s.get(ToolRun, run_id)
        row.tool = tool
        row.args = {**args, "_resolved": ["10.0.0.5"]}
    log: list = []
    assert run_browser_tool(core, run_id, session_factory=lambda ws, proxy, vault, state: BrowserSession(
        ws, proxy, vault=vault, storage_state=state, pw_factory=lambda: _FakePlaywright(log))) == "completed"
    assert any(e[0] == expect for e in log)


def test_browser_evaluate_scrubs_live_session_cookies(world):
    """A JS expression that reads document.cookie must not leak the raw session token to the model."""
    core = world.core
    object.__setattr__(core.settings, "proxy_url", "http://proxy:8080")
    object.__setattr__(core.settings, "browser_ws_url", "ws://browser:3000")
    sid = running(world, "ana", tool="http_request", targets=["10.0.0.5"])
    run_id = _navigate_run(core, sid, {"expression": "document.cookie", "_resolved": ["10.0.0.5"]})
    with core.db.session() as s:
        row = s.get(ToolRun, run_id)
        row.tool = "browser_eval_capture"
        row.args = {**(row.args or {}), "action": "evaluate"}

    def factory(ws, proxy, vault, state):
        fake = _FakePlaywright([])
        orig = fake.browser.new_context

        def new_context(**kw):
            ctx = orig(**kw)
            _install_iso_eval(ctx, lambda expr: "session_id=SECRET_COOKIE_XYZ_999" if "cookie" in expr else {})
            return ctx
        fake.browser.new_context = new_context
        return BrowserSession(ws, proxy, vault=vault, storage_state=state, pw_factory=lambda: fake)

    assert run_browser_tool(core, run_id, session_factory=factory) == "completed"
    with core.db.session() as s:
        row = s.get(ToolRun, run_id)
    blob = core.files.read(row.result_ref).decode("utf-8")
    assert "SECRET_COOKIE_XYZ_999" not in blob and "«secret:cookie." in blob


def test_browser_cdp_scrubs_session_cookies_from_its_result(world):
    """Network.getAllCookies via raw CDP must have its session tokens redacted before the model sees them."""
    core = world.core
    object.__setattr__(core.settings, "proxy_url", "http://proxy:8080")
    object.__setattr__(core.settings, "browser_ws_url", "ws://browser:3000")
    sid = running(world, "ana", tool="http_request", targets=["10.0.0.5"])
    run_id = _navigate_run(core, sid, {"method": "Network.getAllCookies", "_resolved": ["10.0.0.5"]})
    with core.db.session() as s:
        row = s.get(ToolRun, run_id)
        row.tool = "browser_eval_capture"
        row.args = {**(row.args or {}), "action": "cdp"}

    def factory(ws, proxy, vault, state):
        fake = _FakePlaywright([])
        orig = fake.browser.new_context

        def new_context(**kw):
            ctx = orig(**kw)
            orig_send = ctx.cdp.send

            def send(method, params=None):
                if method == "Network.getAllCookies":
                    return {"cookies": [{"name": "session_id", "value": "SECRET_COOKIE_XYZ_999"}]}
                return orig_send(method, params)
            ctx.cdp.send = send
            return ctx
        fake.browser.new_context = new_context
        return BrowserSession(ws, proxy, vault=vault, storage_state=state, pw_factory=lambda: fake)

    assert run_browser_tool(core, run_id, session_factory=factory) == "completed"
    with core.db.session() as s:
        row = s.get(ToolRun, run_id)
    blob = core.files.read(row.result_ref).decode("utf-8")
    assert "SECRET_COOKIE_XYZ_999" not in blob


def test_browser_intercept_blocks_modifies_fulfills_and_clears():
    """The interception handler applies rules in order (block/modify/fulfill), injects «secret:» values,
    passes unmatched requests through, and clear removes everything."""
    fake = _FakePlaywright([])
    vault = Vault()
    sess = BrowserSession("ws://b:3000", "http://proxy:8080", vault=vault, pw_factory=lambda: fake)
    sess.open()

    out = sess.intercept([{"url": "**/analytics/**", "action": "block"}])
    assert out["active"] and out["rules"][0]["action"] == "block"
    blocked = _FakeRoute("http://10.0.0.5/analytics/collect")
    sess._on_route(blocked)
    assert blocked.aborted
    passed = _FakeRoute("http://10.0.0.5/home")                       # no rule matches -> pass through
    sess._on_route(passed)
    assert passed.continued and not passed.aborted

    token = vault.tokenize("super-secret-bearer", kind="auth")        # a vaulted secret
    sess.intercept([{"url": "**/api/**", "action": "modify", "headers": {"Authorization": token}}])
    api = _FakeRoute("http://10.0.0.5/api/orders/1", headers={"accept": "*/*"})
    sess._on_route(api)
    assert api.continue_kwargs["headers"]["Authorization"] == "super-secret-bearer"  # injected real value

    sess.intercept([{"url": "**/flag", "action": "fulfill", "status": 200, "body": "owned"}])
    fake_resp = _FakeRoute("http://10.0.0.5/flag")
    sess._on_route(fake_resp)
    assert fake_resp.fulfill_kwargs["status"] == 200 and fake_resp.fulfill_kwargs["body"] == "owned"

    out = sess.intercept(clear=True)
    assert not out["active"] and out["rules"] == []
    sess.close()


def test_browser_intercept_tool_registers_a_route(world):
    """browser_intercept wired end to end installs a page route via the consumer dispatch table."""
    core = world.core
    object.__setattr__(core.settings, "proxy_url", "http://proxy:8080")
    object.__setattr__(core.settings, "browser_ws_url", "ws://browser:3000")
    sid = running(world, "ana", tool="http_request", targets=["10.0.0.5"])
    run_id = _navigate_run(core, sid, {"rule": {"url": "**/x", "action": "block"}, "_resolved": ["10.0.0.5"]})
    with core.db.session() as s:
        row = s.get(ToolRun, run_id)
        row.tool = "browser_inspect_network"
        row.args = {**(row.args or {}), "action": "intercept_rule"}
    log: list = []
    assert run_browser_tool(core, run_id, session_factory=lambda ws, proxy, vault, state: BrowserSession(
        ws, proxy, vault=vault, storage_state=state, pw_factory=lambda: _FakePlaywright(log))) == "completed"
    assert any(e[0] == "route" for e in log)


def test_browser_cdp_sends_an_allowed_command(world):
    """browser_cdp forwards an allowlisted Chrome DevTools Protocol command and returns its result."""
    core = world.core
    object.__setattr__(core.settings, "proxy_url", "http://proxy:8080")
    object.__setattr__(core.settings, "browser_ws_url", "ws://browser:3000")
    sid = running(world, "ana", tool="http_request", targets=["10.0.0.5"])
    run_id = _navigate_run(core, sid, {"method": "Network.getAllCookies", "_resolved": ["10.0.0.5"]})
    with core.db.session() as s:
        row = s.get(ToolRun, run_id)
        row.tool = "browser_eval_capture"
        row.args = {**(row.args or {}), "action": "cdp"}
    assert run_browser_tool(core, run_id, session_factory=lambda ws, proxy, vault, state: BrowserSession(
        ws, proxy, vault=vault, storage_state=state, pw_factory=lambda: _FakePlaywright([]))) == "completed"
    with core.db.session() as s:
        row = s.get(ToolRun, run_id)
    stored = json.loads(core.files.read(row.result_ref).decode("utf-8"))
    assert stored["method"] == "Network.getAllCookies"


def test_browser_cdp_refuses_a_command_outside_the_allowlist(world):
    """A CDP command that could escape the sandbox (e.g. Target.createTarget) is refused, keeping isolation."""
    core = world.core
    object.__setattr__(core.settings, "proxy_url", "http://proxy:8080")
    object.__setattr__(core.settings, "browser_ws_url", "ws://browser:3000")
    sid = running(world, "ana", tool="http_request", targets=["10.0.0.5"])
    run_id = _navigate_run(core, sid, {"method": "Target.createTarget", "_resolved": ["10.0.0.5"]})
    with core.db.session() as s:
        row = s.get(ToolRun, run_id)
        row.tool = "browser_eval_capture"
        row.args = {**(row.args or {}), "action": "cdp"}
    assert run_browser_tool(core, run_id, session_factory=lambda ws, proxy, vault, state: BrowserSession(
        ws, proxy, vault=vault, storage_state=state, pw_factory=lambda: _FakePlaywright([]))) == "failed"
    with core.db.session() as s:
        assert "not allowed" in (s.get(ToolRun, run_id).error or "").lower()


def test_warm_pool_preserves_thread_affinity_spa_dom_reloads_vault_and_canonicalizes_flows(world):
    core = world.core
    object.__setattr__(core.settings, "proxy_url", "http://proxy:8080")
    object.__setattr__(core.settings, "browser_ws_url", "ws://browser:3000")
    sid = running(world, "ana", tool="http_request", targets=["10.0.0.5"])

    action_log: list[tuple[str, Any]] = []
    pw_threads: list[int] = []
    created_sessions: list[BrowserSession] = []

    class _ThreadTrackingPage(_FakePage):
        def goto(self, url: str, *, wait_until: str = "domcontentloaded", timeout: int = 20_000):
            pw_threads.append(threading.get_ident())
            return super().goto(url, wait_until=wait_until, timeout=timeout)

        def evaluate(self, script: str, arg: Any = None) -> Any:
            pw_threads.append(threading.get_ident())
            if "data-autopwn-ref" in script:
                action_log.append(("snapshot", self.url))
            return super().evaluate(script, arg)

    class _ThreadTrackingPlaywright(_FakePlaywright):
        def __init__(self, log: list[tuple[str, Any]]):
            super().__init__(log)
            self.browser.new_context = self._new_ctx  # type: ignore[method-assign]

        def _new_ctx(self, **kwargs: Any) -> _FakeContext:
            ctx = _FakeContext(kwargs, self.log)
            ctx.page = _ThreadTrackingPage(ctx.cdp, self.log)
            self.browser.contexts.append(ctx)
            return ctx

    fake_pw = _ThreadTrackingPlaywright(action_log)

    def _factory(ws: str, proxy: str, vault: Vault, state: dict | None) -> BrowserSession:
        bs = BrowserSession(ws, proxy, vault=vault, storage_state=state, pw_factory=lambda: fake_pw)
        created_sessions.append(bs)
        return bs

    pool = WarmSessionPool(max_sessions=2, idle_ttl_s=300.0)
    try:
        # Run 1: browser_navigate to http://10.0.0.5:80/app#tab1 (tests RFC-3986 flow enrichment).
        with core.db.session() as s:
            r1 = ToolRun(
                lab_id="web", owner_id="ana", session_id=sid, task_ref="t1",
                tool="browser_session", args={"action": "navigate", "url": "http://10.0.0.5:80/app#tab1", "_resolved": ["10.0.0.5"]},
                klass="touch", queue="browser", status="queued", created_at=1.0,
            )
            s.add(r1)
            s.flush()
            r1_id = r1.id
            f1 = HttpFlow(
                lab_id="web", owner_id="ana", session_id=sid, tool_run_id=r1_id, ts=1.0,
                method="GET", url="http://10.0.0.5/app", host="10.0.0.5", ip="10.0.0.5", status=200,
                verdict="allowed", meta={},
            )
            s.add(f1)
            s.flush()
            f1_id = f1.id

        assert run_browser_tool(core, r1_id, session_factory=_factory, warm_pool=pool) == "completed"
        with core.db.session() as s:
            assert s.get(HttpFlow, f1_id).meta["initiator"]["function"] == "nav"

        # Simulate proxy capturing a brand-new cookie into VaultStore between runs.
        store = VaultStore(core.settings.data_dir, core.settings.signing_secret())
        pv = store.load(sid)
        proxy_ph = pv.tokenize("FRESH_PROXY_SECRET_777", kind="cookie", hint="csrf")
        store.save(sid, pv)

        # Run 2 on a DIFFERENT caller thread: browser_type(@e1, proxy_ph) MUST:
        # - run on the SAME Playwright owner thread (thread affinity),
        # - NOT call goto() again (preserve live SPA DOM),
        # - NOT re-snapshot before typing (live @e1 ref already exists),
        # - reload VaultStore so proxy_ph injects FRESH_PROXY_SECRET_777,
        # - clear stale initiators from Run 1.
        with core.db.session() as s:
            r2 = ToolRun(
                lab_id="web", owner_id="ana", session_id=sid, task_ref="t2",
                tool="browser_act", args={"action": "type", "ref": "@e1", "value": proxy_ph},
                klass="touch", queue="browser", status="queued", created_at=2.0,
            )
            s.add(r2)
            s.flush()
            r2_id = r2.id

        r2_status: list[str] = []

        def _caller_thread():
            r2_status.append(run_browser_tool(core, r2_id, session_factory=_factory, warm_pool=pool))

        t = threading.Thread(target=_caller_thread)
        t.start()
        t.join()
        assert r2_status == ["completed"]
        assert len(created_sessions) == 1
        assert len(set(pw_threads)) == 1
        assert sum(1 for op, _ in action_log if op == "goto") == 1
        # Only 2 snapshots total: 1 during navigate, 1 AFTER type_text (zero pre-type re-snapshot).
        assert sum(1 for op, _ in action_log if op == "snapshot") == 2
        assert ("fill", ('[data-autopwn-ref="e1"]', "FRESH_PROXY_SECRET_777")) in action_log
        assert created_sessions[0].initiators.snapshot() == {}
    finally:
        pool.close_all()


def test_cli_browser_worker_uses_threads_pool(monkeypatch):
    from autopwn import cli

    captured: list[tuple[str, list[str]]] = []
    monkeypatch.setattr("os.execvp", lambda exe, argv: captured.append((exe, list(argv))))
    cli._browser_worker(type("Args", (), {})())
    assert len(captured) == 1
    assert "--pool=threads" in captured[0][1]


def test_session_thread_timeout_and_warm_pool_preserves_session_on_value_error():
    import time

    from autopwn.browser.consumer import WarmSessionPool, _SessionThread

    st = _SessionThread("timeout-test")
    with pytest.raises(TimeoutError):
        st.call(lambda: time.sleep(0.4), timeout=0.05)

    created: list[object] = []

    class _DummySession:
        def __init__(self, *a, **kw):
            created.append(self)

        def open(self):
            pass

        def close(self):
            pass

    pool = WarmSessionPool(max_sessions=2, idle_ttl_s=60.0)
    try:
        def _bad(bs):
            raise ValueError("bad caller input")

        with pytest.raises(ValueError, match="bad caller input"):
            pool.execute("s1", "ws://browser:3000", "http://proxy:8080", Vault(), None, _DummySession, _bad)
        assert pool.execute("s1", "ws://browser:3000", "http://proxy:8080", Vault(), None, _DummySession, lambda bs: "ok") == "ok"
        assert len(created) == 1
    finally:
        pool.close_all()


def test_browser_session_bounds_requests_and_doc_headers():
    bs = BrowserSession("ws://browser:3000", "http://proxy:8080", pw_factory=lambda: _FakePlaywright([]))
    for i in range(1100):
        resp = type("Resp", (), {
            "url": f"http://10.0.0.5/p/{i}",
            "status": 200,
            "headers": {"content-type": "text/html"},
            "request": type("Req", (), {"resource_type": "document"})(),
        })()
        bs._on_response(resp)
    assert len(bs._requests) == 1000
    assert len(bs._doc_headers) == 200


def test_pool_hung_thread_marks_dead_and_rejects_when_saturated():
    import time

    from autopwn.browser.pool import MAX_HUNG_THREADS, WarmSessionPool

    gate = threading.Event()
    pool = WarmSessionPool(max_sessions=4, idle_ttl_s=60.0, call_timeout_s=0.05)
    closed: list[str] = []

    class _Dummy:
        def open(self):
            pass

        def close(self):
            closed.append("closed")

    try:
        for i in range(MAX_HUNG_THREADS):
            with pytest.raises(TimeoutError):
                pool.execute(
                    f"hung-{i}", "ws://b:3000", "http://p:8080", Vault(), None,
                    lambda *_a: _Dummy(), lambda _s: gate.wait(timeout=2.0),
                )
        assert pool.hung_threads >= MAX_HUNG_THREADS
        with pytest.raises(BrowserBusyError):
            pool.execute(
                "new-one", "ws://b:3000", "http://p:8080", Vault(), None,
                lambda *_a: _Dummy(), lambda _s: "ok",
            )
        # Stuck entry must NOT invoke sess.close() on the hung thread
        assert closed == []
    finally:
        gate.set()
        time.sleep(0.05)
        pool.close_all()


def test_browser_app_shutdown_and_reset_runtime(monkeypatch):
    monkeypatch.setenv("AUTOPWN_REDIS_URL", "redis://127.0.0.1:6379/0")
    from autopwn.browser import app as browser_app
    from autopwn.browser import consumer

    calls: list[str] = []

    class _FakePool:
        def close_all(self):
            calls.append("close_all")

    monkeypatch.setattr(consumer, "_DEFAULT_WARM_POOL", _FakePool())
    monkeypatch.setattr(consumer, "_DEFAULT_LIMITER", object())
    browser_app.shutdown_runtime()
    assert calls == ["close_all"]
    assert consumer._DEFAULT_WARM_POOL is None
    browser_app.reset_runtime()
    assert consumer._DEFAULT_LIMITER is None


def test_session_open_cleans_up_on_error_bounds_scripts_and_scopes_inject_origin():
    from autopwn.browser.devtools import vault_storage

    # 1. open() cleans up browser/pw if new_context raises
    fake = _FakePlaywright([])
    fake.browser.new_context = lambda **_kw: (_ for _ in ()).throw(RuntimeError("ctx boom"))  # type: ignore[method-assign]
    bs_fail = BrowserSession("ws://b:3000", "http://p:8080", pw_factory=lambda: fake)
    with pytest.raises(RuntimeError, match="ctx boom"):
        bs_fail.open()
    assert fake.browser.closed is True

    # 2. _scripts is bounded OrderedDict (<=40, <=512KB/file, <=8MB total) and clears on cross-origin nav
    fake2 = _FakePlaywright([])
    bs = BrowserSession("ws://b:3000", "http://p:8080", pw_factory=lambda: fake2)
    bs.open()
    try:
        bs.navigate("http://10.0.0.5/")
        for i in range(45):
            r = _FakeResponse(f"http://10.0.0.5/s{i}.js", 200, {}, "X" * 600_000, "script")
            bs._on_response(r)
        assert len(bs._scripts) <= 40
        assert all(len(v) <= 512 * 1024 for v in bs._scripts.values())
        assert sum(len(v) for v in bs._scripts.values()) <= 8 * 1024 * 1024
        # Cross-origin top-level nav clears cached scripts from previous origin
        bs.navigate("http://10.0.0.6/")
        assert all("10.0.0.5" not in u for u in bs._scripts)

        # 3. Every vault.inject() site honors origin binding
        v = Vault()
        ph_other = v.tokenize("OTHER_ORIGIN_SECRET", kind="cookie", origin="http://other.lab")
        bs.vault.merge_from(v)
        out_type = bs.type_text("@e1", ph_other)
        assert out_type["ref"] == "@e1"
        assert ("fill", ('[data-autopwn-ref="e1"]', ph_other)) in fake2.log
        bs.set_cookies([{"name": "c1", "value": ph_other, "url": "http://10.0.0.6/"}])
        added = [e[1] for e in fake2.log if e[0] == "add_cookies"][-1]
        assert added[0]["value"] == ph_other
        bs.intercept([{"url": "http://10.0.0.6/**", "action": "modify", "headers": {"X-Tok": ph_other}}])
        rt = _FakeRoute("http://10.0.0.6/api")
        bs._on_route(rt)
        assert rt.continue_kwargs["headers"]["X-Tok"] == ph_other

        # 4. devtools.vault_storage accepts origin and tags tokenized secrets
        v2 = Vault()
        res = vault_storage(
            [{"name": "sid", "value": "DEVTOOLS_COOKIE_999"}],
            {"auth_token": "DEVTOOLS_TOKEN_999"},
            {}, v2, origin="http://10.0.0.6",
        )
        c_ph = res["cookies"][0]["value"]
        assert v2.inject(c_ph, origin="http://other.lab") == c_ph
        assert v2.inject(c_ph, origin="http://10.0.0.6") == "DEVTOOLS_COOKIE_999"
    finally:
        bs.close()


def test_consumer_preserves_cancelled_and_resumes_agent_session(world, monkeypatch):
    from autopwn.db.tables import AgentSession

    core = world.core
    object.__setattr__(core.settings, "proxy_url", "http://proxy:8080")
    object.__setattr__(core.settings, "browser_ws_url", "ws://browser:3000")
    sid = running(world, "ana", tool="http_request", targets=["10.0.0.5"])
    run_id = _navigate_run(core, sid, {"url": "http://10.0.0.5/", "_resolved": ["10.0.0.5"]})
    with core.db.session() as s:
        agent_sessions.mark_waiting(s, sid, [run_id])
        s.get(AgentSession, sid).status = "waiting_user"

    resumed: list[str] = []
    monkeypatch.setattr(agent_sessions, "resume_after_run", lambda _c, rid: resumed.append(rid))

    def _cancelling_factory(ws, proxy, vault, state):
        fake = _FakePlaywright([])
        orig = fake.browser.new_context

        def new_context(**kw):
            ctx = orig(**kw)
            orig_goto = ctx.page.goto

            def goto(url, **gkw):
                with core.db.session() as s:
                    row = s.get(ToolRun, run_id)
                    row.status = "cancelled"
                    row.error = "operator cancelled"
                return orig_goto(url, **gkw)

            ctx.page.goto = goto
            return ctx

        fake.browser.new_context = new_context
        return BrowserSession(ws, proxy, vault=vault, storage_state=state, pw_factory=lambda: fake)

    assert run_browser_tool(core, run_id, session_factory=_cancelling_factory) == "cancelled"
    with core.db.session() as s:
        row = s.get(ToolRun, run_id)
        assert row.status == "cancelled"
        assert row.error == "operator cancelled"
        assert row.result_ref == ""
    assert resumed == [run_id]


def test_cdp_strict_default_deny_allowlist_and_param_guards():
    from autopwn.browser.session import _CDP_ALLOWED_METHODS

    # Ensure ToT corrections: Network.getCertificate allowed, Security.getCertificate denied
    assert "Network.getCertificate" in _CDP_ALLOWED_METHODS
    assert "Security.getCertificate" not in _CDP_ALLOWED_METHODS
    assert "Security.visibleSecurityStateChanged" in _CDP_ALLOWED_METHODS
    assert "Security.securityStateChanged" not in _CDP_ALLOWED_METHODS

    sent: list[tuple[str, dict]] = []

    class _StrictFakeCdp(_FakeCdp):
        def send(self, method: str, params: dict | None = None) -> dict:
            sent.append((method, dict(params or {})))
            self.commands.append(method)
            return {"ok": True}

    fake = _FakePlaywright([])
    orig_new_ctx = fake.browser.new_context

    def _new_ctx(**kw):
        ctx = orig_new_ctx(**kw)
        ctx.cdp = _StrictFakeCdp()
        ctx.page.cdp = ctx.cdp
        return ctx

    fake.browser.new_context = _new_ctx  # type: ignore[method-assign]
    bs = BrowserSession("ws://b:3000", "http://p:8080", pw_factory=lambda: fake)
    bs.open()
    try:
        bs.navigate("http://10.0.0.5/")
        # Explicit denials must all fail with ValueError pointing to a safe alternative
        denied_calls = [
            ("Browser.close", {}),
            ("Target.createTarget", {"url": "http://10.0.0.5"}),
            ("IO.read", {"handle": "1"}),
            ("Page.addScriptToEvaluateOnNewDocument", {"source": "1"}),
            ("Page.removeScriptToEvaluateOnNewDocument", {"identifier": "1"}),
            ("Page.setDocumentContent", {"frameId": "1", "html": "<b>x</b>"}),
            ("Page.setBypassCSP", {"enabled": True}),
            ("Page.printToPDF", {}),
            ("Page.setDownloadBehavior", {"behavior": "allow"}),
            ("Page.navigate", {"url": "http://10.0.0.5"}),
            ("Page.captureScreenshot", {}),
            ("DOM.setFileInputFiles", {"files": ["/etc/passwd"]}),
            ("Debugger.setBreakpoint", {"location": {}}),
            ("Debugger.pause", {}),
            ("Debugger.stepOver", {}),
            ("Debugger.setScriptSource", {"scriptId": "1", "scriptSource": ""}),
            ("Runtime.evaluate", {"expression": "1"}),
            ("Runtime.callFunctionOn", {"functionDeclaration": "() => 1"}),
            ("Runtime.addBinding", {"name": "x"}),
            ("Runtime.runScript", {"scriptId": "1"}),
            ("Network.setExtraHTTPHeaders", {"headers": {}}),
            ("Network.setCookie", {"name": "a", "value": "b"}),
            ("Network.deleteCookies", {"name": "a"}),
            ("Network.setRequestInterception", {"patterns": []}),
            ("ServiceWorker.enable", {}),
            ("IndexedDB.deleteDatabase", {"databaseName": "x"}),
            ("IndexedDB.clearObjectStore", {"databaseName": "x", "objectStoreName": "y"}),
            ("CacheStorage.deleteCache", {"cacheId": "x"}),
            ("Security.setIgnoreCertificateErrors", {"ignore": True}),
            ("Security.getCertificate", {"origin": "http://10.0.0.5"}),
            ("Security.securityStateChanged", {}),
            ("SystemInfo.getInfo", {}),
            ("FileSystem.getDirectory", {}),
            ("Tracing.start", {}),
            ("HeapProfiler.takeHeapSnapshot", {}),
            ("Profiler.start", {}),
            ("Memory.getDOMCounters", {}),
            ("WebAuthn.enable", {}),
            # Param guards on allowed methods
            ("Page.createIsolatedWorld", {"frameId": "1", "grantUniversalAccess": True}),
            ("Page.createIsolatedWorld", {"frameId": "1", "grantUniveralAccess": True}),
            ("DOM.getDocument", {"depth": 10}),
            ("DOM.getDocument", {"depth": -1}),
            ("Accessibility.getFullAXTree", {"depth": 9}),
            ("Storage.clearDataForOrigin", {"origin": "http://evil.lab", "storageTypes": "all"}),
            ("Fetch.continueRequest", {"requestId": "1", "url": "file:///etc/passwd"}),
            ("Fetch.continueRequest", {"requestId": "1", "url": "chrome://settings"}),
            ("Fetch.continueRequest", {"requestId": "1", "url": "javascript:alert(1)"}),
            ("Fetch.continueRequest", {"requestId": "1", "url": "data:text/html,hi"}),
            ("Emulation.setUserAgentOverride", {"userAgent": "x", "proxy": "http://evil"}),
        ]
        for method, params in denied_calls:
            with pytest.raises(ValueError, match="not allowed|denied|http|depth|grant|origin|proxy"):
                bs.cdp(method, params)

        # Allowed call sets Debugger.setSkipAllPauses(true) and detaches ephemeral session in finally
        sent.clear()
        out = bs.cdp("Network.getCertificate", {"origin": "http://10.0.0.5"})
        assert out["method"] == "Network.getCertificate"
        assert sent[0] == ("Debugger.setSkipAllPauses", {"skip": True})
        assert sent[1] == ("Network.getCertificate", {"origin": "http://10.0.0.5"})
        assert "__detach__" in fake.browser.contexts[0].cdp.commands
    finally:
        bs.close()


_MOCK_CDP_REPLIES: dict[str, dict[str, Any]] = {
    "IndexedDB.requestDatabaseNames": {"databaseNames": ["appdb"]},
    "IndexedDB.requestDatabase": {
        "databaseWithObjectStores": {
            "name": "appdb", "version": 1,
            "objectStores": [{"name": "kv", "keyPath": "id", "autoIncrement": False, "indexes": []}],
        }
    },
    "IndexedDB.requestData": {
        "hasMore": True,
        "objectStoreDataEntries": [
            {"key": {"type": "string", "value": "k1"}, "value": {"type": "string", "value": "SUPER_SECRET_IDB_VAL " + ("x" * 2000)}},
        ],
    },
    "CacheStorage.requestCacheNames": {
        "caches": [{"cacheId": "c1", "cacheName": "static-v1", "securityOrigin": "http://10.0.0.5"}],
    },
    "CacheStorage.requestEntries": {
        "cacheDataEntries": [{
            "requestURL": "http://10.0.0.5/app.js", "requestMethod": "GET",
            "responseStatus": 200, "responseStatusText": "OK", "responseType": "basic", "responseTime": 1.0,
            "responseHeaders": [{"name": "Authorization", "value": "Bearer SUPER_SECRET_IDB_VAL"}],
        }],
    },
    "Page.getAppManifest": {
        "url": "http://10.0.0.5/manifest.json",
        "data": json.dumps({"name": "LabApp", "token": "SUPER_SECRET_IDB_VAL", "pad": "a" * 70_000}),
        "errors": [],
    },
    "Page.getInstallabilityErrors": {"installabilityErrors": []},
    "DOM.getDocument": {"root": {"nodeId": 1}},
    "DOM.querySelectorAll": {"nodeIds": list(range(2, 70))},
    "DOM.querySelector": {"nodeId": 2},
    "DOM.getAttributes": {"attributes": ["type", "password", "value", "SUPER_SECRET_IDB_VAL", "id", "pw"]},
    "DOM.getOuterHTML": {"outerHTML": "<input value='SUPER_SECRET_IDB_VAL'>" + ("Z" * 3000)},
    "DOM.getBoxModel": {"model": {"width": 100, "height": 20, "content": [0, 0, 100, 0, 100, 20, 0, 20]}},
    "CSS.getComputedStyleForNode": {"computedStyle": [{"name": "display", "value": "block"}]},
    "CSS.getMatchedStylesForNode": {"matchedCSSRules": [{"rule": {"selectorList": {"text": "input"}}}]},
    "DOM.resolveNode": {"object": {"objectId": "obj-1"}},
    "DOMDebugger.getEventListeners": {"listeners": [{"type": "click", "useCapture": False, "passive": False, "once": False}]},
    "Runtime.releaseObject": {},
    "Debugger.getScriptSource": {"scriptSource": "console.log('SUPER_SECRET_IDB_VAL');" + ("a" * 600_000)},
    "CSS.getStyleSheetText": {"text": "body{color:red;}" + ("b" * 20_000)},
}


def test_storage_and_sources_modules_bounded_and_origin_scoped():
    from autopwn.browser import sources, storage
    from autopwn.domain.redaction import Redactor

    v = Vault()
    v.tokenize("SUPER_SECRET_IDB_VAL", kind="storage", origin="http://10.0.0.5")
    red = Redactor(v)

    class _MockCdp:
        def __init__(self):
            self.calls: list[tuple[str, dict]] = []

        def send(self, method: str, params: dict | None = None) -> dict:
            self.calls.append((method, dict(params or {})))
            return _MOCK_CDP_REPLIES.get(method, {})

    cdp = _MockCdp()
    idb = storage.inspect_indexeddb(cdp, "http://10.0.0.5", database="appdb", store="kv", page_size=100, vault=v, redactor=red)
    assert idb["page_size"] == 50  # clamped
    assert "SUPER_SECRET_IDB_VAL" not in str(idb)
    assert len(idb["entries"][0]["value"]) <= storage.MAX_IDB_ENTRY_BYTES + 20

    caches = storage.inspect_cache_storage(cdp, "http://10.0.0.5", cache_name="static-v1", redactor=red)
    assert "requestCachedResponse" not in [m for m, _ in cdp.calls]
    assert "SUPER_SECRET_IDB_VAL" not in str(caches)

    manifest = storage.inspect_manifest(cdp, "http://10.0.0.5", red)
    assert manifest["truncated"] is True
    assert "SUPER_SECRET_IDB_VAL" not in str(manifest)
    assert len(manifest["raw"]) <= storage.MAX_MANIFEST_BYTES

    # Cross-origin cookie write/delete rejected when current_origin is known
    class _Ctx:
        def __init__(self):
            self.added = []
            self.cleared = []

        def add_cookies(self, cs):
            self.added.extend(cs)

        def clear_cookies(self, **kw):
            self.cleared.append(kw)

    ctx = _Ctx()
    with pytest.raises(ValueError, match="origin"):
        storage.set_cookie(ctx, {"name": "a", "value": "1", "url": "http://evil.lab/"}, current_origin="http://10.0.0.5", vault=v)
    with pytest.raises(ValueError, match="origin"):
        storage.delete_cookie(ctx, name="a", current_origin="http://10.0.0.5", url="http://evil.lab/")
    storage.delete_cookie(ctx, name="a", current_origin="http://10.0.0.5")
    assert ctx.cleared and ctx.cleared[0]["name"] == "a" and ctx.cleared[0]["domain"] == "10.0.0.5"

    # Sources: DOM capped at <=50 nodes, attrs & outerHTML redacted/capped
    dom_q = sources.query_dom(cdp, "input", limit=100, redactor=red)
    assert len(dom_q["nodes"]) == 50
    assert dom_q["truncated"] is True
    assert "SUPER_SECRET_IDB_VAL" not in str(dom_q)
    assert len(dom_q["nodes"][0]["outer_html"]) <= sources.MAX_OUTER_HTML

    styles = sources.inspect_element_styles(cdp, "input", redactor=red)
    assert styles["box_model"]["width"] == 100
    assert styles["listeners"][0]["type"] == "click"

    src_page = sources.read_script_source({}, script_id="s1", cdp=cdp, offset=0, limit=1000, redactor=red)
    assert "SUPER_SECRET_IDB_VAL" not in src_page["text"]
    assert src_page["total_bytes"] <= sources.MAX_SCRIPT_SOURCE_BYTES

    css_prev = sources.read_stylesheet_preview(cdp, "ss-1", redactor=red)
    assert len(css_prev["text"].encode("utf-8")) <= sources.MAX_STYLE_PREVIEW_BYTES
    assert css_prev["truncated"] is True

    maps = sources.discover_source_maps(
        [{"url": "http://10.0.0.5/app.js", "body": "//# sourceMappingURL=app.js.map"}],
        {"http://10.0.0.5/hdr.js": {"sourcemap": "hdr.js.map"}},
    )
    assert len(maps) == 2


def test_hardened_evaluate_edit_dom_burp_intercept_ttl_scope_and_masked_screenshots():
    import time

    fake = _FakePlaywright([])
    v = Vault()
    secret_a = v.tokenize("ORIGIN_A_SECRET_999", kind="storage", origin="http://10.0.0.5")
    secret_b = v.tokenize("ORIGIN_B_SECRET_888", kind="storage", origin="http://other.lab")
    in_scope_calls: list[str] = []

    def _scope_check(url: str) -> bool:
        in_scope_calls.append(url)
        return "10.0.0.5" in url

    mask_calls: list[str] = []
    bs = BrowserSession(
        "ws://b:3000", "http://p:8080", vault=v,
        pw_factory=lambda: fake, scope_checker=_scope_check,
    )
    bs.open()
    try:
        bs.navigate("http://10.0.0.5/")

        # 1. Hardened evaluate: validates length/world, scrubs ALL-origin secrets, injects arg via vault
        with pytest.raises(ValueError, match="world"):
            bs.evaluate("1+1", world="god")
        with pytest.raises(ValueError, match="8000"):
            bs.evaluate("x" * 8001)
        with pytest.raises(ValueError, match="8192|8 KB"):
            bs.evaluate("1", arg={"pad": "a" * 9000})

        orig_eval = bs._page.evaluate

        def _ev(expr, arg=None):
            if "autopwn-mask" in str(expr):
                mask_calls.append("mask")
                return {"masked": 1}
            if "autopwn-unmask" in str(expr):
                mask_calls.append("unmask")
                return {"restored": 1}
            if "return_secrets" in str(expr):
                return {"a": "ORIGIN_A_SECRET_999", "b": "ORIGIN_B_SECRET_888", "arg": arg}
            return orig_eval(expr, arg)

        bs._page.evaluate = _ev
        _install_iso_eval(
            bs._context,
            lambda expr: {
                "a": "ORIGIN_A_SECRET_999",
                "b": "ORIGIN_B_SECRET_888",
                "arg": {"b": secret_b},
            } if "return_secrets" in expr else {},
        )
        res = bs.evaluate("return_secrets", world="isolated", arg={"a": secret_a, "b": secret_b})
        assert res["world"] == "isolated"
        assert "ORIGIN_A_SECRET_999" not in str(res)
        assert "ORIGIN_B_SECRET_888" not in str(res)
        # Origin-B placeholder must NOT have been injected for origin-A
        assert res["result"]["arg"]["b"] == secret_b

        # 2. edit_dom rejects invalid action & javascript: URLs, supports safe mutations
        with pytest.raises(ValueError, match="action"):
            bs.edit_dom("#btn", "drop_database")
        with pytest.raises(ValueError, match="unsafe|scheme|javascript"):
            bs.edit_dom("a", "set_attr", attr="href", value="javascript:alert(1)")
        ed = bs.edit_dom("#btn", "enable")
        assert ed["action"] == "enable" and ed["selector"] == "#btn"

        # 3. Burp-style intercept: rule add/list/pause/decide + out-of-scope rejection + 30s TTL
        added = bs.intercept_rule({"url": "**/api/**", "action": "pause"})
        assert added["id"]
        assert len(bs.intercept_list()["rules"]) == 1

        # Simulate out-of-scope set_url rejected immediately
        with pytest.raises(ValueError, match="scope"):
            bs.intercept_rule({"url": "**/api/**", "action": "modify", "set_url": "http://evil.lab/steal"})

        # Pause a request on a worker thread and decide -> forward/modify
        rt = _FakeRoute("http://10.0.0.5/api/orders")
        t = threading.Thread(target=bs._on_route, args=(rt,))
        t.start()
        deadline = time.monotonic() + 2.0
        while not bs.intercept_paused()["paused"] and time.monotonic() < deadline:
            time.sleep(0.01)
        paused = bs.intercept_paused()["paused"]
        assert len(paused) == 1
        pid = paused[0]["id"]
        # Out-of-scope modification is rejected cleanly
        with pytest.raises(ValueError, match="scope"):
            bs.intercept_decide(pid, "modify", set_url="http://evil.lab/x")
        bs.intercept_decide(pid, "modify", set_url="http://10.0.0.5/api/orders/2", headers={"X-Test": "1"})
        t.join(timeout=2.0)
        assert rt.continued and rt.continue_kwargs["url"] == "http://10.0.0.5/api/orders/2"

        # Expired paused request (30s TTL) auto-forwards on sweep
        bs._paused["expired-1"] = {
            "id": "expired-1", "url": "http://10.0.0.5/api/slow", "method": "GET",
            "headers": {}, "phase": "request", "created_at": time.monotonic() - 35.0,
            "expires_at": time.monotonic() - 5.0, "event": threading.Event(), "decision": None,
        }
        swept = bs.intercept_paused()
        assert swept["paused"] == []
        assert bs._paused.get("expired-1") is None

        bs.intercept_clear()
        assert bs.intercept_list()["rules"] == []

        # 4. Bounded screenshots with mandatory masking + restore in finally + debounce
        big_jpg = b"\xff\xd8\xff\xe0" + b"\x00" * (260 * 1024)
        small_jpg = b"\xff\xd8\xff\xe0" + b"\x00" * 1024
        seen_q: list[int] = []

        def _shot(**kw):
            q = kw.get("quality", 80)
            seen_q.append(q)
            return big_jpg if q >= 60 else small_jpg

        bs._page.screenshot = _shot
        # Fails-closed restore even when screenshot raises
        shot = bs.screenshot(checkpoint=True)
        assert shot["bytes"] == len(small_jpg)
        assert seen_q == [60, 40]
        assert mask_calls == ["mask", "unmask"]
        # Second checkpoint immediately within 1500ms is debounced
        deb = bs.screenshot(checkpoint=True)
        assert deb["skipped"] is True and deb["reason"] == "debounced"

        # Oversized clip rejected
        with pytest.raises(ValueError, match="1440"):
            bs.screenshot(clip={"x": 0, "y": 0, "width": 2000, "height": 500})

        # Masking MUST restore in finally even if capture throws
        mask_calls.clear()

        def _boom(**_kw):
            raise RuntimeError("capture failed")

        bs._page.screenshot = _boom
        with pytest.raises(RuntimeError, match="capture failed"):
            bs.screenshot(checkpoint=False)
        assert mask_calls == ["mask", "unmask"]
    finally:
        bs.close()


def test_consumer_dispatches_7_consolidated_actions_and_emits_versioned_envelope(world):
    core = world.core
    object.__setattr__(core.settings, "proxy_url", "http://proxy:8080")
    object.__setattr__(core.settings, "browser_ws_url", "ws://browser:3000")
    sid = running(world, "ana", tool="http_request", targets=["10.0.0.5"])

    cases = [
        ("browser_session", {"action": "status"}),
        ("browser_act", {"action": "edit_dom", "selector": "#btn", "dom_action": "enable"}),
        ("browser_inspect_dom", {"action": "hidden_fields"}),
        ("browser_inspect_network", {"action": "intercept_list"}),
        ("browser_inspect_storage", {"action": "service_workers"}),
        ("browser_inspect_sources", {"action": "source_maps"}),
        ("browser_eval_capture", {"action": "console"}),
    ]
    for tool, args in cases:
        run_id = _navigate_run(core, sid, {**args, "_resolved": ["10.0.0.5"]})
        with core.db.session() as s:
            s.get(ToolRun, run_id).tool = tool
        status = run_browser_tool(
            core, run_id,
            session_factory=lambda ws, proxy, vault, state: BrowserSession(
                ws, proxy, vault=vault, storage_state=state, pw_factory=lambda: _FakePlaywright([]),
            ),
        )
        assert status == "completed", f"{tool} failed"

    # Large payload (> 4096 B) wraps result in versioned artifact envelope schema_version=1
    big_run = _navigate_run(core, sid, {"action": "evaluate", "expression": "big", "_resolved": ["10.0.0.5"]})
    with core.db.session() as s:
        s.get(ToolRun, big_run).tool = "browser_eval_capture"

    def _big_factory(ws, proxy, vault, state):
        fake = _FakePlaywright([])
        orig = fake.browser.new_context

        def _nc(**kw):
            ctx = orig(**kw)
            _install_iso_eval(ctx, lambda e: {"blob": "X" * 5000} if "big" in e else {})
            return ctx

        fake.browser.new_context = _nc
        return BrowserSession(ws, proxy, vault=vault, storage_state=state, pw_factory=lambda: fake)

    assert run_browser_tool(core, big_run, session_factory=_big_factory) == "completed"
    with core.db.session() as s:
        row = s.get(ToolRun, big_run)
    env = json.loads(core.files.read(row.result_ref).decode("utf-8"))
    assert env["schema_version"] == 1
    assert env["kind"] == "eval"
    assert env["kind"] in ("dom", "eval", "application", "sources", "console", "network", "screenshot")
    assert "subkind" in env and "origin" in env and "captured_at" in env and "truncated" in env
    assert env["data"]["result"]["blob"].startswith("XXXX")

    # Consumer-built scope checker enforces live lab ∩ slice on resolved IPs (fails closed)
    from autopwn.browser.consumer import _build_scope_checker
    with core.db.session() as s:
        owner_id = s.get(ToolRun, big_run).owner_id
    checker = _build_scope_checker(core, owner_id, "web")
    assert checker("http://10.0.0.5/api/orders") is True
    assert checker("http://10.0.0.99/admin") is False
    assert _build_scope_checker(core, "missing-user", "web")("http://10.0.0.5/") is False


def test_artifact_kind_distinguishes_all_browser_kinds():
    from autopwn.browser.consumer import _artifact_kind

    assert _artifact_kind("browser_inspect_storage", {"action": "get"}) == "application"
    assert _artifact_kind("browser_inspect_sources", {"action": "list"}) == "sources"
    assert _artifact_kind("browser_inspect_network", {"action": "requests"}) == "network"
    assert _artifact_kind("browser_inspect_dom", {"action": "snapshot"}) == "dom"
    assert _artifact_kind("browser_session", {"action": "navigate"}) == "dom"
    assert _artifact_kind("browser_act", {"action": "click"}) == "dom"
    assert _artifact_kind("browser_eval_capture", {"action": "screenshot"}) == "screenshot"
    assert _artifact_kind("browser_eval_capture", {"action": "console"}) == "console"
    assert _artifact_kind("browser_eval_capture", {"action": "evaluate"}) == "eval"
    assert _artifact_kind("browser_eval_capture", {"action": "cdp"}) == "eval"


def test_consumer_always_wraps_four_devtools_tools_even_under_threshold(world):
    core = world.core
    object.__setattr__(core.settings, "proxy_url", "http://proxy:8080")
    object.__setattr__(core.settings, "browser_ws_url", "ws://browser:3000")
    sid = running(world, "ana", tool="http_request", targets=["10.0.0.5"])

    cases = [
        ("browser_inspect_storage", {"action": "service_workers"}, "application"),
        ("browser_inspect_sources", {"action": "source_maps"}, "sources"),
        ("browser_inspect_network", {"action": "requests"}, "network"),
        ("browser_eval_capture", {"action": "console"}, "console"),
    ]
    for tool, args, expected_kind in cases:
        run_id = _navigate_run(core, sid, {**args, "_resolved": ["10.0.0.5"]})
        with core.db.session() as s:
            s.get(ToolRun, run_id).tool = tool
        status = run_browser_tool(
            core, run_id,
            session_factory=lambda ws, proxy, vault, state: BrowserSession(
                ws, proxy, vault=vault, storage_state=state, pw_factory=lambda: _FakePlaywright([]),
            ),
        )
        assert status == "completed", tool
        with core.db.session() as s:
            ref = s.get(ToolRun, run_id).result_ref
        env = json.loads(core.files.read(ref).decode("utf-8"))
        assert env["schema_version"] == 1, tool
        assert env["kind"] == expected_kind, tool
        assert env["subkind"] == args["action"], tool
        assert isinstance(env["data"], dict), tool


def test_browser_limiter_wait_timeout_waits_for_user_slot_release():
    import time

    limiter = BrowserLimiter(redis_client=None, max_global=2, max_per_user=1, wait_timeout=1.5)
    entered = threading.Event()
    results: list[str] = []

    def _first():
        with limiter.slot("u1"):
            entered.set()
            time.sleep(0.2)
            results.append("first_done")

    t = threading.Thread(target=_first)
    t.start()
    assert entered.wait(timeout=1.0)
    with limiter.slot("u1"):
        results.append("second_ok")
    t.join()
    assert results == ["first_done", "second_ok"]


def test_always_wrap_envelope_matches_devtools_contract():
    from autopwn.browser.consumer import _always_wrap_envelope

    for tool, args in (
        ("browser_inspect_storage", {"action": "get"}),
        ("browser_inspect_sources", {"action": "list"}),
        ("browser_inspect_network", {"action": "requests"}),
        ("browser_eval_capture", {"action": "console"}),
        ("browser_eval_capture", {"action": "screenshot"}),
    ):
        assert _always_wrap_envelope(tool, args) is True, (tool, args)
    for tool, args in (
        ("browser_session", {"action": "navigate"}),
        ("browser_inspect_dom", {"action": "snapshot"}),
        ("browser_eval_capture", {"action": "evaluate"}),
        ("browser_eval_capture", {"action": "cdp"}),
    ):
        assert _always_wrap_envelope(tool, args) is False, (tool, args)


def test_navigate_waits_for_spa_settle_before_snapshot_and_screenshot():
    events: list[str] = []
    fake = _FakePlaywright([])
    with BrowserSession("ws://browser:3000", "http://proxy:8080", pw_factory=lambda: fake) as sess:
        page = sess._page
        orig_snapshot = sess.snapshot
        orig_thumb = sess._try_viewport_thumb

        page.wait_for_load_state = lambda state, timeout=0: events.append(f"load:{state}:{timeout}")
        page.wait_for_timeout = lambda ms: events.append(f"wait:{ms}")
        sess.snapshot = lambda: (events.append("snapshot"), orig_snapshot())[1]
        sess._try_viewport_thumb = lambda: (events.append("thumb"), orig_thumb())[1]

        sess.navigate("http://10.0.0.5/", wait_until="domcontentloaded")
    assert events[:4] == ["load:networkidle:4000", "wait:350", "snapshot", "thumb"]


def test_browser_act_post_interaction_spa_settle_validation_and_redacted_intercept_clear():
    from autopwn.browser.consumer import _ensure_ref, _friendly_error
    from autopwn.browser.session import MAX_INTERCEPT_RULES

    events: list[str] = []
    fake = _FakePlaywright([])
    with BrowserSession("ws://browser:3000", "http://proxy:8080", pw_factory=lambda: fake) as sess:
        page = sess._page
        page.wait_for_load_state = lambda state, timeout=0: events.append(f"load:{state}:{timeout}")
        page.wait_for_timeout = lambda ms: events.append(f"wait:{ms}")
        orig_snapshot = sess.snapshot
        snap_calls = 0

        def _counting_snap(**kw):
            nonlocal snap_calls
            snap_calls += 1
            return orig_snapshot(**kw)

        sess.snapshot = _counting_snap
        sess.navigate("http://10.0.0.5/", wait_until="domcontentloaded")
        events.clear()

        # click / type(submit=True) / press / select / history settle SPA state
        clicked = sess.click("@e2")
        assert events == ["load:domcontentloaded:3000", "load:networkidle:2000", "wait:200"]
        assert "console_errors" in clicked

        events.clear()
        sess.type_text("@e1", "abc", submit=True)
        assert events == ["load:domcontentloaded:3000", "load:networkidle:2000", "wait:200"]

        events.clear()
        sess.press("Enter", ref="@e1")
        assert events == ["load:domcontentloaded:3000", "load:networkidle:2000", "wait:200"]

        events.clear()
        sess.select_option("@e2", value="admin")
        assert events == ["load:networkidle:2000", "wait:200"]

        events.clear()
        sess.history("reload")
        assert events == ["load:domcontentloaded:3000", "load:networkidle:2000", "wait:200"]

        # Action input validation hints
        with pytest.raises(ValueError, match="requires ref"):
            sess.click("  ")
        with pytest.raises(ValueError, match="value or label"):
            sess.select_option("@e2")

        # _ensure_ref skips unnecessary snapshot for CSS selectors, refreshes missing @eN refs
        before_snaps = snap_calls
        _ensure_ref(sess, "#login-btn")
        assert snap_calls == before_snaps
        _ensure_ref(sess, "@e99")
        assert snap_calls == before_snaps + 1

        # intercept_clear(rule_id) redacts headers/body instead of leaking raw rule dicts
        r1 = sess.intercept_rule({"url": "**/a", "action": "modify", "headers": {"Authorization": "Bearer TOPSECRET"}})
        r2 = sess.intercept_rule({"url": "**/b", "action": "block"})
        cleared = sess.intercept_clear(r2["id"])
        assert len(cleared["rules"]) == 1
        assert set(cleared["rules"][0]) == {"id", "url", "action"}
        assert "TOPSECRET" not in json.dumps(cleared)
        assert cleared["rules"][0]["id"] == r1["id"]

        # MAX_INTERCEPT_RULES caps runaway rule growth
        for i in range(MAX_INTERCEPT_RULES - 1):
            sess.intercept_rule({"url": f"**/r/{i}", "action": "block"})
        with pytest.raises(ValueError, match=f"max {MAX_INTERCEPT_RULES}"):
            sess.intercept_rule({"url": "**/overflow", "action": "block"})
        sess.intercept_clear()

    assert "wait a few seconds" in _friendly_error("browser_session", BrowserBusyError("browser_busy: active"))
    assert "isolated world failed" in _friendly_error("browser_eval_capture", RuntimeError("isolated-world evaluation unavailable"))
    assert "snapshot" in _friendly_error("browser_act", RuntimeError("strict mode violation: resolved to 3"))


def test_navigate_shrinks_spa_settle_when_goto_consumes_pool_budget(monkeypatch):
    import autopwn.browser.session as sess_mod

    clock = {"t": 100.0}
    monkeypatch.setattr(sess_mod.time, "monotonic", lambda: clock["t"])
    events: list[str] = []
    fake = _FakePlaywright([])
    with BrowserSession("ws://browser:3000", "http://proxy:8080", pw_factory=lambda: fake) as sess:
        page = sess._page
        orig_goto = page.goto

        def _slow_goto(url, **kw):
            clock["t"] += 37.0
            return orig_goto(url, **kw)

        page.goto = _slow_goto
        page.wait_for_load_state = lambda state, timeout=0: events.append(f"load:{state}:{timeout}")
        page.wait_for_timeout = lambda ms: events.append(f"wait:{ms}")
        sess.navigate("http://10.0.0.5/", wait_until="domcontentloaded", capture_screenshot=False)
    assert events == []


def test_is_blank_image_and_screenshot_retries_once_on_solid_white_frame():
    import io

    from PIL import Image, ImageDraw

    from autopwn.browser.session import _is_blank_image

    white_buf = io.BytesIO()
    Image.new("RGB", (64, 64), (255, 255, 255)).save(white_buf, format="JPEG")
    white_jpg = white_buf.getvalue()

    real_buf = io.BytesIO()
    img = Image.new("RGB", (64, 64), (240, 240, 240))
    draw = ImageDraw.Draw(img)
    draw.rectangle([8, 8, 56, 56], fill=(20, 120, 220))
    img.save(real_buf, format="JPEG")
    real_jpg = real_buf.getvalue()

    assert _is_blank_image(white_jpg) is True
    assert _is_blank_image(real_jpg) is False
    assert _is_blank_image(b"fake-jpg") is False

    waits: list[int] = []
    frames = [white_jpg, real_jpg]
    fake = _FakePlaywright([])
    with BrowserSession("ws://browser:3000", "http://proxy:8080", pw_factory=lambda: fake) as sess:
        page = sess._page
        page.wait_for_timeout = lambda ms: waits.append(ms)
        page.screenshot = lambda **_kw: frames.pop(0)
        out = sess.screenshot(checkpoint=False, image_type="jpeg")
    assert waits == [800]
    assert out["image_bytes"] == real_jpg


def test_type_text_rejects_unresolved_vault_placeholder_with_hint():
    vault = Vault()
    vault.tokenize("super-secret-value", kind="password", origin="http://10.0.0.5")
    real_tok = vault.manifest()[0]["placeholder"]
    fake = _FakePlaywright([])
    with BrowserSession("ws://browser:3000", "http://proxy:8080", vault=vault, pw_factory=lambda: fake) as sess:
        sess.navigate("http://10.0.0.5/")
        with pytest.raises(ValueError, match="unresolved vault placeholder") as exc:
            sess.type_text("#pw", "«secret:operator_password»")
    msg = str(exc.value)
    assert real_tok in msg
    assert "super-secret-value" not in msg
    assert "Never invent" in msg


def test_warm_pool_invokes_force_abort_on_eval_timeout_and_webp_mime_matches():
    import io

    from PIL import Image

    from autopwn.browser.pool import WarmSessionPool

    aborted = threading.Event()
    gate = threading.Event()

    class _AbortableDummy:
        def open(self):
            pass

        def close(self):
            pass

        def force_abort(self):
            aborted.set()
            gate.set()

    pool = WarmSessionPool(max_sessions=2, call_timeout_s=5.0)
    try:
        with pytest.raises(TimeoutError):
            pool.execute(
                "s-eval", "ws://b:3000", "http://p:8080", Vault(), None,
                lambda *_a: _AbortableDummy(),
                lambda _s: gate.wait(timeout=3.0),
                call_timeout_s=0.05,
            )
        assert aborted.is_set()
    finally:
        gate.set()
        pool.close_all()

    # screenshot(format="webp") produces real WebP bytes matching image/webp
    png_buf = io.BytesIO()
    Image.new("RGB", (32, 32), (10, 80, 160)).save(png_buf, format="PNG")
    png_bytes = png_buf.getvalue()
    fake = _FakePlaywright([])
    with BrowserSession("ws://b:3000", "http://p:8080", pw_factory=lambda: fake) as sess:
        sess._page.screenshot = lambda **_kw: png_bytes
        out = sess.screenshot(checkpoint=False, image_type="webp")
        assert out["mime"] == "image/webp"
        assert out["image_bytes"][:4] == b"RIFF" and out["image_bytes"][8:12] == b"WEBP"

        # Chromium 160 returns 'Protocol error (Runtime.evaluate): Internal error' on CDP timeout;
        # must report evaluation timeout cleanly instead of falling back to unbounded page.evaluate().
        terminated: list[str] = []

        class _TimeoutCdp:
            def send(self, method: str, params: dict | None = None) -> dict:
                if method == "Page.getFrameTree":
                    return {"frameTree": {"frame": {"id": "f1"}}}
                if method == "Page.createIsolatedWorld":
                    return {"executionContextId": 7}
                if method == "Runtime.evaluate":
                    raise RuntimeError("CDPSession.send: Protocol error (Runtime.evaluate): Internal error")
                if method == "Runtime.terminateExecution":
                    terminated.append(method)
                return {}

            def on(self, *_a, **_kw) -> None:
                pass

            def detach(self) -> None:
                pass

        sess._context.new_cdp_session = lambda _page: _TimeoutCdp()
        ev = sess.evaluate("while(true){}", world="isolated", timeout_ms=500)
        assert ev["result"] is None
        assert "timed out" in str(ev.get("exception", {}).get("text", "")).lower()
        assert terminated == ["Runtime.terminateExecution"]


def test_read_stylesheet_numeric_index_and_lockfree_pause_control():
    import time

    from autopwn.browser.consumer import _try_lockfree_pause_control
    from autopwn.browser.pool import WarmSessionPool

    fake = _FakePlaywright([])
    with BrowserSession("ws://b:3000", "http://p:8080", pw_factory=lambda: fake) as sess:
        orig_eval = sess._page.evaluate

        def _eval(script, arg=None):
            if "document.styleSheets" in str(script) and arg == 0:
                return "body { color: green; }"
            return orig_eval(script, arg) if arg is not None else orig_eval(script)

        sess._page.evaluate = _eval
        css = sess.read_stylesheet("0")
        assert css["stylesheet_id"] == "0"
        assert "color: green" in css["text"]

        # Lock-free pause control unblocks a paused route without holding run_lock
        pool = WarmSessionPool(max_sessions=2)
        try:
            sess.intercept([{"url": "http://10.0.0.5/**", "action": "pause"}])
            rt = _FakeRoute("http://10.0.0.5/api/items")
            worker_t = threading.Thread(target=sess._on_route, args=(rt,), daemon=True)
            worker_t.start()
            # Register live session in pool entry directly
            entry, _ = pool._acquire_entry("s-pause", "ws://b:3000", "http://p:8080")
            entry.session = sess
            deadline = time.monotonic() + 2.0
            paused = {"paused": []}
            while time.monotonic() < deadline:
                paused = _try_lockfree_pause_control(pool, "s-pause", "browser_inspect_network", {"action": "intercept_paused"}) or {"paused": []}
                if paused["paused"]:
                    break
                time.sleep(0.02)
            assert len(paused["paused"]) == 1
            pid = paused["paused"][0]["id"]
            dec = _try_lockfree_pause_control(
                pool, "s-pause", "browser_inspect_network",
                {"action": "intercept_decide", "pause_id": pid, "decision": "drop"},
            )
            assert dec is not None and dec["decision"] == "drop"
            worker_t.join(timeout=2.0)
            assert not worker_t.is_alive() and rt.aborted is True
        finally:
            pool._entries.clear()

