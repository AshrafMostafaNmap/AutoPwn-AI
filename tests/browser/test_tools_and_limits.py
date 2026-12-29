"""Tests for browser tool catalog registration, mode caps, URL scoping, JS surface extraction, and browser-worker CLI (T12.1, T12.3)."""
from __future__ import annotations

from unittest.mock import patch

import pytest

from autopwn import cli
from autopwn.browser.consumer import CONSOLIDATED_BROWSER_TOOLS
from autopwn.domain.agent_plan import Klass, Mode
from autopwn.services import agent_sessions, tool_runs
from autopwn.services.errors import Forbidden
from autopwn.services.toolcatalog import CATALOG, EXPLORE_TOOLS, MAX_ACTIVE, offered
from autopwn.toolkit import dispatch
from tests.services.test_agent import NO_DNS, running


def test_browser_tools_registered_and_mode_limits_enforced():
    browser_catalog = {name for name, spec in CATALOG.items() if spec.queue == "browser"}
    assert browser_catalog == set(CONSOLIDATED_BROWSER_TOOLS)
    assert "browser_extract_js_surface" in CATALOG
    assert CATALOG["browser_extract_js_surface"].klass is Klass.READ

    # PLAN mode never exposes browser touch tools
    plan_names = {s.name for s in offered(Mode.PLAN, tuple(CONSOLIDATED_BROWSER_TOOLS))}
    assert not (plan_names & set(CONSOLIDATED_BROWSER_TOOLS))

    # EXECUTE mode with all explore tools stays strictly <= MAX_ACTIVE (18)
    exec_tools = offered(Mode.EXECUTE, EXPLORE_TOOLS)
    assert len(exec_tools) <= MAX_ACTIVE
    assert "browser_session" in EXPLORE_TOOLS


def test_tool_runs_submit_extracts_url_host_and_enforces_scope_on_browser_queue(world):
    sid = running(world, "ana", tool="browser_session", targets=["10.0.0.5"])
    run = tool_runs.submit(
        world.core, world.actor("ana"), sid, "browser_session",
        {"action": "navigate", "url": "http://10.0.0.5/login"}, resolver=NO_DNS,
    )
    assert run.queue == "browser"
    assert run.args["_resolved"] == ["10.0.0.5"]
    assert ("autopwn.tool", run.id) in world.queue.sent

    # Out-of-scope URL is refused before reaching the browser queue (R15 / policy)
    with pytest.raises(Forbidden):
        tool_runs.submit(
            world.core, world.actor("ana"), sid, "browser_session",
            {"action": "navigate", "url": "http://10.0.0.7/admin"}, resolver=NO_DNS,
        )

    # browser_session(action="diff_contexts") enforces scope via URL as well
    sid2 = running(world, "ana", tool="browser_session", targets=["10.0.0.5"])
    run2 = tool_runs.submit(
        world.core, world.actor("ana"), sid2, "browser_session",
        {"action": "diff_contexts", "url": "http://10.0.0.5/api/orders/1"}, resolver=NO_DNS,
    )
    assert run2.queue == "browser"

    # Complete first run before queuing the 3rd (R13 caps active runs per user at 2)
    from autopwn.db.tables import ToolRun
    world.change(ToolRun, run.id, status="completed")

    # Follow-up browser_inspect_dom without explicit url inherits current task's approved target
    sid3 = running(world, "ana", tool="browser_inspect_dom", targets=["10.0.0.5"])
    run3 = tool_runs.submit(world.core, world.actor("ana"), sid3, "browser_inspect_dom", {"action": "snapshot"}, resolver=NO_DNS)
    assert run3.queue == "browser"
    assert run3.args["_resolved"] == ["10.0.0.5"]


def test_browser_extract_js_surface_isolates_artifacts_and_uses_context_isolated_fast_helper(world, monkeypatch):
    sid = running(world, "ana", klass=Klass.READ, tool="browser_extract_js_surface", targets=["10.0.0.5"])
    actor = world.actor("ana")

    # Foreign/unknown ref is rejected cleanly (anti-probing, N2)
    refused = dispatch(world.core, actor, sid, "browser_extract_js_surface", {"ref": "a" * 64})
    assert not refused.ok and "no such artifact" in refused.error

    # Store a real JS bundle artifact authorized for this session
    bundle = b'// === http://10.0.0.5/app.js ===\nfetch("/api/v2/export?all=1");\n//# sourceMappingURL=app.js.map\n'
    sha = world.core.files.put(bundle)
    with world.core.db.session() as s:
        agent_sessions.record_artifact(s, sid, sha)

    # Offline / deterministic extraction works even without an LLM provider
    res = dispatch(world.core, actor, sid, "browser_extract_js_surface", {"ref": sha})
    assert res.ok
    assert "/api/v2/export" in res.data["endpoints"]

    # Injected js_analyzer callback (moved out of toolkit/ in Phase 1B) runs cleanly
    seen_calls: list[dict] = []

    def _js_analyzer(_actor, _sid, text):
        seen_calls.append({"text": text})
        return {"dynamic_routes": ["/api/v2/export"], "sinks": ["innerHTML"]}, ""

    res_llm = dispatch(world.core, actor, sid, "browser_extract_js_surface", {"ref": sha}, js_analyzer=_js_analyzer)
    assert res_llm.ok
    assert len(seen_calls) == 1
    assert "dynamic_routes" in res_llm.data["llm_analysis"]


def test_browser_worker_cli_and_app_heartbeat(monkeypatch):
    monkeypatch.setenv("AUTOPWN_REDIS_URL", "redis://localhost:6379/0")
    from autopwn.browser import app as browser_app

    assert callable(getattr(browser_app, "_say_alive", None))
    with patch("os.execvp") as execvp:
        cli._browser_worker(None)
    argv = execvp.call_args[0][1]
    assert "autopwn.browser.app" in argv
    assert argv[argv.index("-Q") + 1] == "browser"


def test_browser_screenshot_auto_thumb_and_tool_status_surface(world):
    from autopwn.browser.consumer import run_browser_tool
    from autopwn.browser.session import BrowserSession
    from autopwn.db.tables import ToolRun
    from tests.browser.test_session_and_consumer import _FakePlaywright

    png_bytes = b"\x89PNG\r\n\x1a\n" + b"\x00" * 32
    jpeg_bytes = b"\xff\xd8\xff\xe0" + b"\x00" * 32
    log: list = []

    def factory(ws_url, proxy_url, vault, storage_state):
        def _pw():
            pw = _FakePlaywright(log)
            orig_connect = pw.chromium.connect

            def _connect(url, timeout=15_000):
                b = orig_connect(url, timeout=timeout)
                orig_ctx = b.new_context

                def _new_ctx(**kw):
                    ctx = orig_ctx(**kw)
                    ctx.page.screenshot = lambda **_k: png_bytes if _k.get("type") == "png" else jpeg_bytes
                    orig_goto = ctx.page.goto

                    def _goto(u, **gkw):
                        r = orig_goto(u, **gkw)
                        ctx.cdp.emit("Security.visibleSecurityStateChanged", {
                            "visibleSecurityState": {"securityState": "secure", "certificateSecurityState": {"protocol": "TLS 1.3"}},
                        })
                        ctx.cdp.emit("Network.responseReceived", {
                            "response": {"url": u, "status": 200, "protocol": "h2", "mimeType": "text/html", "securityState": "secure"},
                        })
                        return r

                    ctx.page.goto = _goto
                    return ctx

                b.new_context = _new_ctx
                return b

            pw.chromium.connect = _connect
            return pw

        return BrowserSession(ws_url, proxy_url, vault=vault, storage_state=storage_state, pw_factory=_pw)

    assert "browser_eval_capture" in CATALOG and "browser_eval_capture" in EXPLORE_TOOLS

    world.set(browser_ws_url="ws://browser:3000", proxy_url="http://proxy:8080")
    sid = running(world, "ana", tool="browser_eval_capture", targets=["10.0.0.5"])
    run = tool_runs.submit(
        world.core, world.actor("ana"), sid, "browser_eval_capture",
        {"action": "screenshot", "url": "http://10.0.0.5/dashboard", "format": "png", "full_page": True}, resolver=NO_DNS,
    )
    assert run_browser_tool(world.core, run.id, session_factory=factory) == "completed"

    with world.core.db.session() as s:
        row = s.get(ToolRun, run.id)
        shot_sha = (row.args or {}).get("_screenshot", "")
    assert len(shot_sha) == 64
    assert world.core.files.read(shot_sha) == png_bytes
    assert agent_sessions.artifact_allowed(world.core, world.actor("ana"), sid, shot_sha)

    status = dispatch(world.core, world.actor("ana"), sid, "tool_status", {"run": run.id, "wait": 0})
    assert status.ok
    assert status.data["screenshot_ref"] == shot_sha
    assert "image_bytes" not in str(status.data)

    # browser_session(action="navigate") auto-captures a viewport thumbnail without breaking navigation
    sid2 = running(world, "ana", tool="browser_session", targets=["10.0.0.5"])
    nav_run = tool_runs.submit(
        world.core, world.actor("ana"), sid2, "browser_session",
        {"action": "navigate", "url": "http://10.0.0.5/login"}, resolver=NO_DNS,
    )
    assert run_browser_tool(world.core, nav_run.id, session_factory=factory) == "completed"
    with world.core.db.session() as s:
        nav_row = s.get(ToolRun, nav_run.id)
        thumb_sha = (nav_row.args or {}).get("_screenshot", "")
    assert len(thumb_sha) == 64
    assert world.core.files.read(thumb_sha) == jpeg_bytes

    # tool_status on a large >4KB navigate envelope surfaces crisp browser fields without HTML/elements blobs
    nav_status = dispatch(world.core, world.actor("ana"), sid2, "tool_status", {"run": nav_run.id, "wait": 0})
    assert nav_status.ok
    assert nav_status.data["screenshot_ref"] == thumb_sha
    assert nav_status.data["url"] == "http://10.0.0.5/login"
    assert nav_status.data["title"] == "Lab Page"
    assert nav_status.data["snapshot_total"] == 2
    assert nav_status.data["summary"]["snapshot"] == {"total": 2, "truncated": False}
    assert nav_status.data["summary"]["console_errors"] == 1
    assert "raw_html" not in nav_status.data["summary"]
    assert "elements" not in nav_status.data["summary"].get("snapshot", {})

    # Blank page (empty title + 0 interactive elements) emits an explicit warning in both consumer and tool_status
    from autopwn.browser.consumer import _store_artifacts

    blank_summary, blank_ref, _ = _store_artifacts(
        world.core, "browser_session", {"action": "navigate"},
        {
            "url": "http://10.0.0.5/blank", "status": 200, "title": "", "console_errors": 2,
            "snapshot": {"total": 0, "truncated": False, "elements": []},
            "dom": {"links": ["http://10.0.0.5/x"] * 250},
            "raw_html": "<html><body><div id='root'></div></body></html>",
        },
    )
    assert blank_summary["title"] == ""
    assert blank_summary["snapshot"] == {"total": 0, "truncated": False}
    assert blank_summary["console_errors"] == 2
    assert "blank or unloaded" in blank_summary["warning"]
    assert "raw_html" not in blank_summary
    world.change(ToolRun, nav_run.id, result_ref=blank_ref, args={"action": "navigate", "_resolved": ["10.0.0.5"]})
    blank_status = dispatch(world.core, world.actor("ana"), sid2, "tool_status", {"run": nav_run.id, "wait": 0})
    assert blank_status.ok
    assert blank_status.data["snapshot_total"] == 0
    assert "blank or unloaded" in blank_status.data["summary"]["warning"]


def test_browser_blocks_cdp_exfil_fulfill_injection_and_scrubs_snapshot():
    from autopwn.browser.session import BrowserSession
    from autopwn.domain.vault import Vault

    v = Vault()
    ph = v.tokenize("PLAIN_SECRET_VAL_55", kind="cookie", hint="auth")
    bs = BrowserSession("ws://browser:3000", "http://proxy:8080", vault=v)

    with pytest.raises(ValueError):
        bs.cdp("Storage.setCookies", {"cookies": []})
    with pytest.raises(ValueError):
        bs.cdp("DOM.setFileInputFiles", {"files": ["/etc/passwd"]})

    # Intercept fulfill MUST NOT inject vault secrets into response bodies
    fulfilled: list[dict] = []

    class FakeRoute:
        def __init__(self):
            self.request = type("R", (), {"url": "http://10.0.0.5/a", "headers": {}})()

        def fulfill(self, **kw):
            fulfilled.append(kw)

        def continue_(self, **kw):
            pass

        def abort(self):
            pass

    bs._intercept_rules = [{"action": "fulfill", "url": "**", "status": 200, "headers": {"X-T": ph}, "body": ph}]
    bs._on_route(FakeRoute())
    assert fulfilled and "PLAIN_SECRET_VAL_55" not in fulfilled[0]["body"]
    assert "PLAIN_SECRET_VAL_55" not in fulfilled[0]["headers"]["X-T"]

    # Snapshot scrubs secrets from element text & dom
    class FakePage:
        url = "http://10.0.0.5/profile"

        def title(self):
            return "Profile"

        def content(self):
            return "<html></html>"

        def evaluate(self, js, arg=None):
            if "data-autopwn-ref" in js:
                return [{"ref": "e1", "tag": "input", "type": "text", "text": f"v={ph} PLAIN_SECRET_VAL_55", "visible": True}]
            return {"comments": ["token=PLAIN_SECRET_VAL_55"], "meta": [], "links": [], "forms": []}

    bs._page = FakePage()
    snap = bs.snapshot()
    assert "PLAIN_SECRET_VAL_55" not in str(snap["snapshot"])
    assert "PLAIN_SECRET_VAL_55" not in str(snap["dom"])


def test_eval_single_execution_isolated_fail_closed_and_max_paused_cap():
    import threading
    import time

    from autopwn.browser.session import MAX_PAUSED, BrowserSession, _build_safe_eval_expr
    from autopwn.domain.vault import Vault

    # 1. _build_safe_eval_expr binds const __v = __fn(); so side effects run exactly once
    wrapped = _build_safe_eval_expr("window.counter++", {"k": 1})
    assert "const __v = __fn();" in wrapped
    assert wrapped.count("__fn()") == 1

    # 2. evaluate(world="isolated") MUST fail closed instead of falling back to main-world page.evaluate
    main_calls: list[str] = []

    class _NoIsoCdp:
        def send(self, method: str, params: dict | None = None) -> dict:
            return {}

        def on(self, event: str, cb) -> None:
            pass

        def detach(self) -> None:
            pass

    class _Page:
        url = "http://10.0.0.5/"

        def on(self, *_a, **_kw):
            pass

        def remove_listener(self, *_a, **_kw):
            pass

        def evaluate(self, expr, arg=None):
            if "indexedDB" in str(expr):
                return {}
            main_calls.append(str(expr))
            return "MAIN_WORLD_VAL"

    class _Ctx:
        def new_cdp_session(self, page):
            return _NoIsoCdp()

        def cookies(self):
            return []

    bs = BrowserSession("ws://b:3000", "http://p:8080", vault=Vault())
    bs._context = _Ctx()
    bs._page = _Page()
    with pytest.raises(RuntimeError, match="isolated"):
        bs.evaluate("1+1", world="isolated")
    assert main_calls == []
    # Explicit world="main" may use main-world page.evaluate
    out = bs.evaluate("1+1", world="main")
    assert out["world"] == "main" and out["result"] == "MAIN_WORLD_VAL"
    assert len(main_calls) == 1

    # 3. _paused caps held intercepts at MAX_PAUSED (32) by auto-forwarding the oldest
    assert MAX_PAUSED == 32
    oldest_ev = threading.Event()
    bs._paused["old-0"] = {
        "id": "old-0", "url": "http://10.0.0.5/0", "method": "GET", "headers": {},
        "phase": "request", "created_at": time.monotonic(),
        "expires_at": time.monotonic() + 30.0, "event": oldest_ev, "decision": None,
    }
    for i in range(1, MAX_PAUSED):
        bs._paused[f"old-{i}"] = {
            "id": f"old-{i}", "url": f"http://10.0.0.5/{i}", "method": "GET", "headers": {},
            "phase": "request", "created_at": time.monotonic(),
            "expires_at": time.monotonic() + 30.0, "event": threading.Event(), "decision": None,
        }
    continued: list[str] = []

    class _Route:
        request = type("R", (), {"url": "http://10.0.0.5/overflow", "method": "GET", "headers": {}})()

        def continue_(self, **_kw):
            continued.append("overflow")

    t = threading.Thread(target=bs._handle_pause_rule, args=(_Route(), "http://10.0.0.5/overflow"))
    t.start()
    deadline = time.monotonic() + 2.0
    while not oldest_ev.is_set() and time.monotonic() < deadline:
        time.sleep(0.01)
    assert oldest_ev.is_set()
    assert len(bs._paused) <= MAX_PAUSED
    bs._release_all_paused()
    t.join(timeout=2.0)
    assert continued == ["overflow"]
