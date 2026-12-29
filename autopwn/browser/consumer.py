"""Browser tool consumer: concurrency caps, encrypted state/vault sync, versioned artifact spill, CDP enrichment."""
from __future__ import annotations

import json
import logging
import os
import re
import tempfile
import threading
import time
import uuid
from collections.abc import Callable
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cryptography.fernet import Fernet, InvalidToken
from sqlalchemy import select

from ..db.tables import HttpFlow, ToolRun, User
from ..domain.vault import Vault, canonical_origin
from ..services import agent_plans, agent_sessions, events, policy
from ..services import proxy as proxy_svc
from ..services.access import access_to
from ..services.core import Actor, Core
from ..services.vault_store import VaultStore, derive_session_key
from .devtools import canonicalize_url, correlate_network_with_flows
from .pool import BrowserBusyError, SessionFactory, WarmSessionPool, _SessionThread, _WarmEntry  # noqa: F401
from .session import _REF_RX, BrowserSession

log = logging.getLogger(__name__)

ARTIFACT_THRESHOLD = 4096
ARTIFACT_SCHEMA_VERSION = 1
_URL_CREDS = re.compile(r"(https?://)([^:@/\s]+):([^@/\s]+)@")

_ACQUIRE_LUA = """
local t = redis.call('TIME')
local now_ms = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)
local max_u = tonumber(ARGV[1])
local max_g = tonumber(ARGV[2])
local ttl_ms = tonumber(ARGV[3])
local lease = ARGV[4]
local exp = now_ms + ttl_ms

redis.call('ZREMRANGEBYSCORE', KEYS[2], '-inf', now_ms)
if redis.call('ZCARD', KEYS[2]) >= max_g then
    return -2
end

redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', now_ms)
if redis.call('ZCARD', KEYS[1]) >= max_u then
    return -1
end

redis.call('ZADD', KEYS[1], exp, lease)
redis.call('ZADD', KEYS[2], exp, lease)
redis.call('PEXPIRE', KEYS[1], ttl_ms * 2)
redis.call('PEXPIRE', KEYS[2], ttl_ms * 2)
return 1
"""

_RELEASE_LUA = """
redis.call('ZREM', KEYS[1], ARGV[1])
redis.call('ZREM', KEYS[2], ARGV[1])
if redis.call('ZCARD', KEYS[1]) == 0 then
    redis.call('DEL', KEYS[1])
end
return 1
"""


def _scrub_urls(text: str) -> str:
    return _URL_CREDS.sub(r"\1\2:***@", text)


_NAV_FAIL_HINTS = ("timeout", "net::", "err_", "econnrefused", "econnreset", "name_not_resolved",
                   "connection refused", "connection reset", "unreachable", "dns")


_BLANK_PAGE_WARNING = (
    "page appears blank or unloaded (empty title and 0 interactive elements); "
    "check status/console_errors or wait for SPA render before claiming the UI loaded"
)


def _friendly_error(tool: str, exc: Exception) -> str:
    name = type(exc).__name__
    msg = _scrub_urls(str(exc))
    low = msg.lower()
    hint = ""
    if isinstance(exc, BrowserBusyError) or "browser_busy" in low:
        hint = " — wait a few seconds for the active browser action to finish, then retry once."
    elif isinstance(exc, TimeoutError) or "timed out after" in low:
        hint = " — the browser action exceeded its timeout; retry with wait_until='domcontentloaded' or inspect console/network."
    elif tool == "browser_session" and any(k in low for k in _NAV_FAIL_HINTS):
        hint = (" — the page did not load: the target may be unreachable from the isolated browser "
                "(it reaches targets only through the proxy), too slow, or blocking automated clients. "
                "Check the host is in scope and reachable, try wait_until='domcontentloaded', or raise "
                "timeout_ms. Do not just retry the identical call.")
    elif tool == "browser_act" and ("strict mode violation" in low or "waiting for locator" in low):
        hint = " — element was not uniquely matched or visible; run browser_inspect_dom(action='snapshot') to refresh @eN refs."
    elif "isolated-world evaluation unavailable" in low:
        hint = " — CDP isolated world failed; pass world='main' only if inspecting app-owned globals on an authorized lab page."
    if hint:
        return f"{name}: {msg}{hint}"[:420]
    return _scrub_urls(f"{name}: {msg}")[:300]


class BrowserLimiter:
    """Enforces 1 active browser session per user and N (default 2) server-wide with crash-safe release."""

    def __init__(
        self,
        redis_client: Any = None,
        *,
        max_global: int = 2,
        max_per_user: int = 1,
        ttl: int = 300,
        wait_timeout: float = 0.0,
    ):
        self._redis = redis_client
        self.max_global = max_global
        self.max_per_user = max_per_user
        self.ttl = ttl
        self.wait_timeout = max(0.0, float(wait_timeout))
        self._lock = threading.Lock()
        self._global_active = 0
        self._user_active: dict[str, int] = {}

    @contextmanager
    def slot(self, user_id: str):
        if self._redis is not None:
            with self._redis_slot(user_id):
                yield
            return
        with self._memory_slot(user_id):
            yield

    def _try_acquire_memory(self, user_id: str) -> str:
        with self._lock:
            if self._user_active.get(user_id, 0) >= self.max_per_user:
                return "browser_busy: user already has an active browser session"
            if self._global_active >= self.max_global:
                return "browser_busy: server browser capacity reached"
            self._user_active[user_id] = self._user_active.get(user_id, 0) + 1
            self._global_active += 1
            return ""

    def _release_memory(self, user_id: str) -> None:
        with self._lock:
            self._global_active = max(0, self._global_active - 1)
            left = self._user_active.get(user_id, 1) - 1
            if left <= 0:
                self._user_active.pop(user_id, None)
            else:
                self._user_active[user_id] = left

    @contextmanager
    def _memory_slot(self, user_id: str):
        deadline = time.monotonic() + self.wait_timeout
        while True:
            err = self._try_acquire_memory(user_id)
            if not err:
                break
            if time.monotonic() >= deadline:
                raise BrowserBusyError(err)
            time.sleep(min(0.2, max(0.02, deadline - time.monotonic())))
        try:
            yield
        finally:
            self._release_memory(user_id)

    def _try_acquire_redis(self, u_key: str, g_key: str, ttl_ms: int, lease_id: str) -> tuple[bool, str]:
        use_lua = True
        try:
            res = int(self._redis.eval(_ACQUIRE_LUA, 2, u_key, g_key, self.max_per_user, self.max_global, ttl_ms, lease_id))
        except Exception as e:
            if "unknown command" in str(e).lower() or isinstance(e, (AttributeError, NotImplementedError)):
                use_lua = False
                res = self._acquire_zset_fallback(u_key, g_key, ttl_ms, lease_id)
            else:
                raise
        if res == -1:
            return use_lua, "browser_busy: user already has an active browser session"
        if res == -2:
            return use_lua, "browser_busy: server browser capacity reached"
        return use_lua, ""

    def _release_redis(self, u_key: str, g_key: str, lease_id: str, use_lua: bool) -> None:
        try:
            if use_lua:
                self._redis.eval(_RELEASE_LUA, 2, u_key, g_key, lease_id)
            else:
                self._redis.zrem(u_key, lease_id)
                self._redis.zrem(g_key, lease_id)
                if int(self._redis.zcard(u_key)) == 0:
                    self._redis.delete(u_key)
        except Exception:
            log.warning("failed releasing Redis browser limiter slot", exc_info=True)

    @contextmanager
    def _redis_slot(self, user_id: str):
        u_key = f"autopwn:browser:active:user:{user_id}"
        g_key = "autopwn:browser:active:global"
        lease_id = uuid.uuid4().hex
        ttl_ms = max(1, int(self.ttl * 1000))
        deadline = time.monotonic() + self.wait_timeout
        while True:
            use_lua, err = self._try_acquire_redis(u_key, g_key, ttl_ms, lease_id)
            if not err:
                break
            if time.monotonic() >= deadline:
                raise BrowserBusyError(err)
            time.sleep(min(0.2, max(0.02, deadline - time.monotonic())))
        try:
            yield
        finally:
            self._release_redis(u_key, g_key, lease_id, use_lua)

    def _acquire_zset_fallback(self, u_key: str, g_key: str, ttl_ms: int, lease_id: str) -> int:
        with self._lock:
            sec, usec = self._redis.time()
            now_ms = int(sec) * 1000 + int(usec) // 1000
            exp = now_ms + ttl_ms
            self._redis.zremrangebyscore(g_key, "-inf", now_ms)
            if int(self._redis.zcard(g_key)) >= self.max_global:
                return -2
            self._redis.zremrangebyscore(u_key, "-inf", now_ms)
            if int(self._redis.zcard(u_key)) >= self.max_per_user:
                return -1
            self._redis.zadd(u_key, {lease_id: exp})
            self._redis.zadd(g_key, {lease_id: exp})
            self._redis.pexpire(u_key, ttl_ms * 2)
            self._redis.pexpire(g_key, ttl_ms * 2)
            return 1


def _state_path(vaults_dir: Path, session_id: str) -> Path:
    return Path(vaults_dir) / f"{session_id}.state.enc"


def _load_browser_state(vaults_dir: Path, secret: str, session_id: str) -> dict[str, Any]:
    if not session_id:
        return {}
    key = derive_session_key(secret, session_id)
    path = _state_path(vaults_dir, session_id)
    if not path.is_file():
        return {}
    try:
        raw = Fernet(key).decrypt(path.read_bytes())
        data = json.loads(raw.decode("utf-8"))
        return data if isinstance(data, dict) else {}
    except (InvalidToken, ValueError, json.JSONDecodeError):
        return {}


def _save_browser_state(vaults_dir: Path, secret: str, session_id: str, state: dict[str, Any]) -> None:
    if not session_id:
        return
    key = derive_session_key(secret, session_id)
    path = _state_path(vaults_dir, session_id)
    path.parent.mkdir(parents=True, exist_ok=True)
    blob = Fernet(key).encrypt(json.dumps(state, separators=(",", ":")).encode("utf-8"))
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{session_id}.state.", suffix=".tmp")
    try:
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        with os.fdopen(fd, "wb") as fh:
            fh.write(blob)
        os.replace(tmp, path)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _ensure_page(session: BrowserSession, args: dict[str, Any], saved_url: str) -> None:
    explicit_url = str(args.get("url") or "").strip()
    live_url = session.current_url
    if explicit_url:
        if canonicalize_url(explicit_url) != canonicalize_url(live_url):
            session.navigate(explicit_url)
        return
    if (not live_url or live_url == "about:blank") and saved_url and saved_url.startswith(("http://", "https://")):
        session.navigate(saved_url)


# ── Consolidated Pro-CDP handler helpers ───────────────────────────────────────────

def _h_navigate(session: BrowserSession, args: dict[str, Any], saved_url: str) -> dict[str, Any]:
    url = str(args.get("url") or "")
    if not url:
        raise ValueError("browser_navigate requires url")
    return session.navigate(url, wait_until=str(args.get("wait_until") or "domcontentloaded"),
                            timeout_ms=args.get("timeout_ms"))


def _h_diff_contexts(session: BrowserSession, args: dict[str, Any], saved_url: str) -> dict[str, Any]:
    url = str(args.get("url") or saved_url or "")
    if not url:
        raise ValueError("diff_contexts requires url")
    return session.diff_contexts(
        url, headers_a=args.get("headers_a"), headers_b=args.get("headers_b"),
        cookies_a=args.get("cookies_a"), cookies_b=args.get("cookies_b"),
        label_a=str(args.get("label_a") or "context_a"), label_b=str(args.get("label_b") or "context_b"),
    )


def _ensure_ref(session: BrowserSession, ref: str) -> None:
    text = str(ref or "").strip()
    if text and _REF_RX.match(text) and not session.has_ref(text):
        session.snapshot()


def _h_click(session: BrowserSession, args: dict[str, Any]) -> dict[str, Any]:
    ref = str(args.get("ref") or "")
    _ensure_ref(session, ref)
    return session.click(ref)


def _h_type(session: BrowserSession, args: dict[str, Any]) -> dict[str, Any]:
    ref = str(args.get("ref") or "")
    _ensure_ref(session, ref)
    return session.type_text(ref, str(args.get("value") or ""), submit=bool(args.get("submit", False)))


def _h_screenshot(session: BrowserSession, args: dict[str, Any]) -> dict[str, Any]:
    return session.screenshot(
        full_page=bool(args.get("full_page", False)),
        selector=str(args.get("selector") or ""),
        image_type=str(args.get("format") or "jpeg"),
        quality=int(args.get("quality") or 80),
        checkpoint=bool(args.get("checkpoint", False)),
        clip=args.get("clip"),
    )


# ── Consolidated Pro-CDP handlers (7 actions) ──────────────────────────────────────

def _c_session(session: BrowserSession, args: dict[str, Any], saved_url: str) -> dict[str, Any]:
    act = str(args.get("action") or "status").lower()
    if act == "navigate":
        return _h_navigate(session, args, saved_url)
    if act == "diff_contexts":
        return _h_diff_contexts(session, args, saved_url)
    _ensure_page(session, args, saved_url)
    if act == "status":
        return session.status_summary()
    if act == "history":
        return session.history(str(args.get("direction") or args.get("history_action") or "reload"))
    if act == "wait":
        return session.wait(
            selector=str(args.get("selector") or ""), load_state=str(args.get("load_state") or ""),
            ms=int(args.get("ms") or 0), timeout_ms=int(args.get("timeout_ms") or 10_000),
        )
    raise ValueError(f"unknown browser_session action '{act}'")


def _c_act(session: BrowserSession, args: dict[str, Any], saved_url: str) -> dict[str, Any]:
    _ensure_page(session, args, saved_url)
    act = str(args.get("action") or "").lower()
    if act == "click":
        return _h_click(session, args)
    if act == "type":
        return _h_type(session, args)
    if act == "press":
        ref = str(args.get("ref") or "")
        _ensure_ref(session, ref)
        return session.press(str(args.get("keys") or ""), ref=ref)
    if act == "select":
        ref = str(args.get("ref") or "")
        _ensure_ref(session, ref)
        return session.select_option(ref, value=str(args.get("value") or ""), label=str(args.get("label") or ""))
    if act == "hover":
        ref = str(args.get("ref") or "")
        _ensure_ref(session, ref)
        return session.hover(ref)
    if act == "scroll":
        return session.scroll(selector=str(args.get("selector") or ""), dy=int(args.get("dy") or 0))
    if act == "edit_dom":
        return session.edit_dom(
            str(args.get("selector") or ""),
            str(args.get("dom_action") or "enable"),
            attr=str(args.get("attr") or ""),
            value=str(args.get("value") or ""),
        )
    raise ValueError(f"unknown browser_act action '{act}'")


def _c_inspect_dom(session: BrowserSession, args: dict[str, Any], saved_url: str) -> dict[str, Any]:
    _ensure_page(session, args, saved_url)
    act = str(args.get("action") or "snapshot").lower()
    if act == "snapshot":
        return session.snapshot(selector=str(args.get("selector") or ""))
    if act == "query":
        return session.query_dom(str(args.get("selector") or ""), limit=int(args.get("limit") or 50))
    if act == "hidden_fields":
        return session.hidden_fields()
    if act == "styles":
        return session.element_styles(
            str(args.get("selector") or ""),
            include_matched=bool(args.get("include_matched", True)),
            include_computed=bool(args.get("include_computed", True)),
            include_box=bool(args.get("include_box", True)),
            include_listeners=bool(args.get("include_listeners", True)),
        )
    if act == "ax_tree":
        return session.ax_tree(depth=int(args.get("depth") or 5))
    raise ValueError(f"unknown browser_inspect_dom action '{act}'")


def _c_inspect_network(session: BrowserSession, args: dict[str, Any], saved_url: str) -> dict[str, Any]:
    _ensure_page(session, args, saved_url)
    act = str(args.get("action") or "requests").lower()
    if act == "requests":
        return session.network_requests(kind=str(args.get("kind") or ""), contains=str(args.get("contains") or ""), limit=int(args.get("limit") or 150))
    if act == "websocket":
        return session.websocket_frames(limit=int(args.get("limit") or 100))
    if act == "sse":
        return session.sse_messages(limit=int(args.get("limit") or 100))
    if act == "correlate":
        return session.correlate_flows(list(args.get("flows") or []), tool_run_id=str(args.get("tool_run_id") or ""))
    if act == "intercept_rule":
        return session.intercept_rule(args.get("rule") or {})
    if act == "intercept_list":
        return session.intercept_list()
    if act == "intercept_clear":
        return session.intercept_clear(str(args.get("rule_id") or ""))
    if act == "intercept_paused":
        return session.intercept_paused()
    if act == "intercept_decide":
        return session.intercept_decide(
            str(args.get("pause_id") or ""), str(args.get("decision") or "forward"),
            set_url=str(args.get("set_url") or ""), method=str(args.get("method") or ""),
            headers=args.get("headers"), post_data=args.get("post_data"),
            status=args.get("status"), body=args.get("body"),
        )
    if act == "replay":
        return session.replay(
            str(args.get("target_url") or args.get("url") or ""),
            method=str(args.get("method") or "GET"), headers=args.get("headers"),
            body=str(args.get("body") or ""), follow_redirects=bool(args.get("follow_redirects", False)),
        )
    raise ValueError(f"unknown browser_inspect_network action '{act}'")


def _c_inspect_storage(session: BrowserSession, args: dict[str, Any], saved_url: str) -> dict[str, Any]:
    _ensure_page(session, args, saved_url)
    act = str(args.get("action") or "get").lower()
    if act == "get":
        return session.get_storage()
    if act == "audit":
        return session.audit_storage()
    if act == "cookies":
        return session.cookies_summary()
    if act == "set_cookie":
        return session.set_cookies([args["cookie"]] if isinstance(args.get("cookie"), dict) else (args.get("cookies") or []))
    if act == "delete_cookie":
        return session.delete_cookie(str(args.get("name") or ""), domain=str(args.get("domain") or ""), path=str(args.get("path") or "/"), url=str(args.get("cookie_url") or ""))
    if act == "set_storage":
        if args.get("key"):
            return session.set_storage_item(str(args.get("area") or "local"), str(args["key"]), args.get("value"))
        return session.set_storage(local=args.get("local"), session=args.get("session"))
    if act == "remove_storage":
        return session.remove_storage_item(str(args.get("area") or "local"), str(args.get("key") or ""))
    if act == "indexeddb":
        return session.indexeddb(database=str(args.get("database") or ""), store=str(args.get("store") or ""), skip_count=int(args.get("skip_count") or 0), page_size=int(args.get("page_size") or 20))
    if act == "cache_storage":
        return session.cache_storage(cache_name=str(args.get("cache_name") or ""), skip_count=int(args.get("skip_count") or 0), page_size=int(args.get("page_size") or 50))
    if act == "service_workers":
        return session.service_workers()
    if act == "manifest":
        return session.manifest()
    raise ValueError(f"unknown browser_inspect_storage action '{act}'")


def _c_inspect_sources(session: BrowserSession, args: dict[str, Any], saved_url: str) -> dict[str, Any]:
    _ensure_page(session, args, saved_url)
    act = str(args.get("action") or "surface").lower()
    if act == "surface":
        return session.get_sources()
    if act == "list":
        return session.list_sources()
    if act == "script":
        return session.read_script(
            script_id=str(args.get("script_id") or ""), url=str(args.get("script_url") or ""),
            offset=int(args.get("offset") or 0), limit=int(args.get("limit") or 65_536),
        )
    if act == "stylesheets":
        return session.list_stylesheets()
    if act == "stylesheet":
        return session.read_stylesheet(str(args.get("stylesheet_id") or ""), max_bytes=int(args.get("max_bytes") or 16_384))
    if act == "source_maps":
        return session.source_maps()
    raise ValueError(f"unknown browser_inspect_sources action '{act}'")


def _c_eval_capture(session: BrowserSession, args: dict[str, Any], saved_url: str) -> dict[str, Any]:
    _ensure_page(session, args, saved_url)
    act = str(args.get("action") or "").lower()
    if act == "evaluate":
        return session.evaluate(
            str(args.get("expression") or ""),
            args.get("arg"),
            world=str(args.get("world") or "isolated"),
            timeout_ms=int(args.get("timeout_ms") or 5000),
            max_bytes=int(args.get("max_bytes") or 16_384),
        )
    if act == "console":
        return session.get_console(level=str(args.get("level") or ""))
    if act == "screenshot":
        return _h_screenshot(session, args)
    if act == "cdp":
        return session.cdp(str(args.get("method") or ""), args.get("params") or {})
    raise ValueError(f"unknown browser_eval_capture action '{act}'")


_RAW_TOOLS: dict[str, Any] = {
    "browser_session": _c_session,
    "browser_act": _c_act,
    "browser_inspect_dom": _c_inspect_dom,
    "browser_inspect_network": _c_inspect_network,
    "browser_inspect_storage": _c_inspect_storage,
    "browser_inspect_sources": _c_inspect_sources,
    "browser_eval_capture": _c_eval_capture,
}


def _dispatch_action(session: BrowserSession, tool: str, args: dict[str, Any], saved_url: str) -> dict[str, Any]:
    if tool in _RAW_TOOLS:
        return _RAW_TOOLS[tool](session, args, saved_url)
    raise KeyError(f"unknown browser tool '{tool}'")


def _enrich_flows(core: Core, run_id: str, initiators: dict[str, dict[str, Any]], meta_entries: list[dict[str, Any]] | None = None) -> None:
    if not initiators and not meta_entries:
        return
    canon_map = {canonicalize_url(u): info for u, info in initiators.items() if u}
    with core.db.session() as s:
        flows = s.scalars(select(HttpFlow).where(HttpFlow.tool_run_id == run_id)).all()
        by_flow_id = {
            m["flow_id"]: m["network"]
            for m in correlate_network_with_flows(meta_entries or [], flows, tool_run_id=run_id)
        }
        for flow in flows:
            net = by_flow_id.get(flow.id)
            if net is not None:
                flow.meta = {**(flow.meta or {}), "initiator": net.get("initiator") or {}, "network": net}
                continue
            info = canon_map.get(canonicalize_url(flow.url))
            if info:
                flow.meta = {**(flow.meta or {}), "initiator": info}


_DEVTOOLS_ENVELOPE_TOOLS = frozenset({
    "browser_inspect_storage",
    "browser_inspect_sources",
    "browser_inspect_network",
})


def _artifact_kind(tool: str, args: dict[str, Any]) -> str:
    act = str(args.get("action") or "").lower()
    if tool == "browser_inspect_storage":
        return "application"
    if tool == "browser_inspect_sources":
        return "sources"
    if tool == "browser_inspect_network":
        return "network"
    if tool == "browser_eval_capture":
        if act == "screenshot":
            return "screenshot"
        if act == "console":
            return "console"
        return "eval"
    return "dom"


_CONSOLIDATED_BROWSER_TOOLS = frozenset({
    "browser_session", "browser_act", "browser_inspect_dom",
    "browser_inspect_network", "browser_inspect_storage",
    "browser_inspect_sources", "browser_eval_capture",
})


def _always_wrap_envelope(tool: str, args: dict[str, Any]) -> bool:
    return tool in _DEVTOOLS_ENVELOPE_TOOLS or (
        tool == "browser_eval_capture" and str(args.get("action") or "").lower() in ("console", "screenshot")
    )


def _envelope_origin(result: dict[str, Any]) -> str:
    raw = str(result.get("origin") or result.get("url") or "")
    try:
        return canonical_origin(raw) if raw else ""
    except ValueError:
        return ""


_SUMMARY_SCALAR_KEYS = (
    "url", "title", "status", "console_errors", "screenshot_ref", "html_ref",
    "bundle_ref", "html_bytes", "mime", "full_page", "checkpoint", "skipped",
    "reason", "count", "issue_count", "total", "script_count", "matched",
    "changed", "world", "truncated",
)


def _compact_browser_summary(
    tool: str,
    result: dict[str, Any],
    *,
    kind: str,
    subkind: str,
    origin: str,
    result_ref: str,
    payload_bytes: int,
) -> dict[str, Any]:
    summary: dict[str, Any] = {
        "tool": tool, "schema_version": ARTIFACT_SCHEMA_VERSION,
        "kind": kind, "subkind": subkind, "origin": origin,
        "artifact_ref": result_ref, "bytes": payload_bytes,
    }
    for key in _SUMMARY_SCALAR_KEYS:
        if key in result and result[key] is not None:
            summary[key] = result[key]
    snap = result.get("snapshot")
    if isinstance(snap, dict):
        summary["snapshot"] = {
            "total": int(snap.get("total") or 0),
            "truncated": bool(snap.get("truncated", False)),
        }
        if not str(result.get("title") or "").strip() and int(snap.get("total") or 0) == 0:
            summary["warning"] = _BLANK_PAGE_WARNING
    if isinstance(result.get("security_issues"), list):
        summary["security_issues_count"] = len(result["security_issues"])
    return summary


def _store_artifacts(core: Core, tool: str, args: dict[str, Any], result: dict[str, Any]) -> tuple[dict[str, Any], str, list[str]]:
    extra_refs: list[str] = []
    raw_html = result.pop("raw_html", None)
    bundle_text = result.pop("bundle_text", None)
    image_bytes = result.pop("image_bytes", None)
    if isinstance(image_bytes, (bytes, bytearray)) and image_bytes:
        shot_ref = core.files.put(bytes(image_bytes))
        result["screenshot_ref"] = shot_ref
        extra_refs.append(shot_ref)
    if bundle_text is not None:
        bundle_ref = core.files.put(bundle_text.encode("utf-8", errors="replace"))
        result["bundle_ref"] = bundle_ref
        extra_refs.append(bundle_ref)
    if raw_html is not None:
        result["html_bytes"] = len(raw_html)
        if len(raw_html) > ARTIFACT_THRESHOLD:
            html_ref = core.files.put(raw_html.encode("utf-8", errors="replace"))
            result["html_ref"] = html_ref
            extra_refs.append(html_ref)
    snap = result.get("snapshot")
    if isinstance(snap, dict) and not str(result.get("title") or "").strip() and int(snap.get("total") or 0) == 0:
        result.setdefault("warning", _BLANK_PAGE_WARNING)
    raw_payload = json.dumps(result, ensure_ascii=False, default=str).encode("utf-8")
    is_large = len(raw_payload) > ARTIFACT_THRESHOLD
    if not is_large and not _always_wrap_envelope(tool, args):
        result_ref = core.files.put(raw_payload)
        extra_refs.append(result_ref)
        return result, result_ref, extra_refs
    kind = _artifact_kind(tool, args)
    subkind = str(args.get("action") or tool)
    origin = _envelope_origin(result)
    envelope = {
        "schema_version": ARTIFACT_SCHEMA_VERSION,
        "kind": kind,
        "subkind": subkind,
        "origin": origin,
        "captured_at": datetime.now(UTC).isoformat(),
        "truncated": bool(result.get("truncated", False)),
        "data": result,
    }
    payload = json.dumps(envelope, ensure_ascii=False, default=str).encode("utf-8")
    result_ref = core.files.put(payload)
    extra_refs.append(result_ref)
    if not is_large:
        return result, result_ref, extra_refs
    summary = _compact_browser_summary(
        tool, result, kind=kind, subkind=subkind, origin=origin,
        result_ref=result_ref, payload_bytes=len(payload),
    )
    return summary, result_ref, extra_refs


def _build_scope_checker(core: Core, owner_id: str, lab_id: str) -> Callable[[str], bool]:
    """Snapshot lab hosts + effective scope (lab ∩ slice) so the owner thread never touches SQLAlchemy."""
    try:
        with core.db.session() as s:
            user = s.get(User, owner_id)
            if user is None or not user.active:
                return lambda _url: False
            actor = Actor(id=user.id, username=user.username, role=user.role)
            access = access_to(s, actor, lab_id)
            hosts = dict(access.lab.hosts or {})
            scope = access.scope
    except Exception:
        log.warning("failed building browser scope checker for user=%s lab=%s; failing closed", owner_id, lab_id, exc_info=True)
        return lambda _url: False

    def _check(url: str) -> bool:
        try:
            resolved = policy.resolve([url], hosts)
        except Exception:
            return False
        ips = [ip for found in resolved.values() for ip in found]
        if not ips:
            return False
        pieces = [p for ip in ips for p in scope.around_exclusions(ip)]
        return scope.check(pieces or ips).allowed

    return _check


def _default_factory(ws_url: str, proxy_url: str, vault: Vault, storage_state: dict[str, Any] | None) -> BrowserSession:
    return BrowserSession(ws_url, proxy_url, vault=vault, storage_state=storage_state)


_DEFAULT_LIMITER: BrowserLimiter | None = None
_DEFAULT_WARM_POOL: WarmSessionPool | None = None


def shutdown_runtime() -> None:
    global _DEFAULT_WARM_POOL
    pool = _DEFAULT_WARM_POOL
    _DEFAULT_WARM_POOL = None
    if pool is not None:
        pool.close_all()


def reset_runtime() -> None:
    global _DEFAULT_LIMITER
    shutdown_runtime()
    _DEFAULT_LIMITER = None


def _limiter_for(core: Core) -> BrowserLimiter:
    global _DEFAULT_LIMITER
    if _DEFAULT_LIMITER is None:
        _DEFAULT_LIMITER = BrowserLimiter(
            core.redis, max_global=core.settings.browser_max_concurrent, max_per_user=1, wait_timeout=20.0,
        )
    return _DEFAULT_LIMITER


def _pool_for(core: Core) -> WarmSessionPool:
    global _DEFAULT_WARM_POOL
    if _DEFAULT_WARM_POOL is None:
        _DEFAULT_WARM_POOL = WarmSessionPool(max_sessions=core.settings.browser_max_concurrent)
    return _DEFAULT_WARM_POOL


def _call_timeout_for(tool: str, args: dict[str, Any]) -> float | None:
    if tool == "browser_eval_capture" and str(args.get("action") or "").strip().lower() == "evaluate":
        try:
            raw_ms = int(args.get("timeout_ms") or 3_000)
        except (TypeError, ValueError):
            raw_ms = 3_000
        clamped_ms = max(250, min(raw_ms, 5_000))
        return (clamped_ms / 1000.0) + 3.0
    return None


def _try_lockfree_pause_control(
    warm_pool: WarmSessionPool | None,
    session_id: str | None,
    tool: str,
    args: dict[str, Any],
) -> dict[str, Any] | None:
    """Service Burp `intercept_paused`/`intercept_decide` directly without deadlocking on `run_lock`."""
    if not session_id or warm_pool is None or tool != "browser_inspect_network":
        return None
    action = str(args.get("action") or "").strip().lower()
    if action not in ("intercept_paused", "intercept_decide"):
        return None
    live = warm_pool.peek_session(session_id)
    if live is None:
        return None
    if action == "intercept_paused":
        return live.intercept_paused()
    return live.intercept_decide(
        str(args.get("pause_id") or ""),
        str(args.get("decision") or "forward"),
        headers=args.get("headers"),
        body=args.get("body"),
        status=args.get("status"),
        set_url=str(args.get("set_url") or ""),
        method=str(args.get("method") or ""),
        post_data=args.get("post_data"),
    )


def _execute_browser_session(
    core: Core,
    run_id: str,
    session_id: str | None,
    tool: str,
    args: dict[str, Any],
    vault: Vault,
    saved: dict[str, Any],
    factory: SessionFactory,
    warm_pool: WarmSessionPool | None,
    scope_checker: Callable[[str], bool] | None = None,
) -> tuple[dict[str, Any], dict[str, dict[str, Any]], list[dict[str, Any]], dict[str, Any]]:
    secret = core.settings.signing_secret()
    saved_url = str(saved.get("url") or "")

    def _step(bs: BrowserSession) -> tuple[dict[str, Any], dict[str, dict[str, Any]], list[dict[str, Any]], dict[str, Any]]:
        bs.initiators.clear()
        bs.reload_vault(vault)
        if hasattr(bs, "set_scope_checker"):
            bs.set_scope_checker(scope_checker)
        raw_result = _dispatch_action(bs, tool, args, saved_url)
        initiators = bs.initiators.snapshot()
        meta_entries = bs.initiators.recent_requests() if hasattr(bs.initiators, "recent_requests") else []
        next_state = bs.export_state()
        if bs.vault is not vault:
            vault.merge_from(bs.vault)
        return raw_result, initiators, meta_entries, next_state

    if session_id and warm_pool is not None:
        proxy_url = proxy_svc.proxy_url_for(core.settings.proxy_url, secret, f"{proxy_svc.SESSION_RUN_PREFIX}{session_id}")
        return warm_pool.execute(
            session_id, core.settings.browser_ws_url, proxy_url,
            vault, saved.get("storage_state"), factory, _step,
            call_timeout_s=_call_timeout_for(tool, args),
        )
    proxy_url = proxy_svc.proxy_url_for(core.settings.proxy_url, secret, run_id)
    with factory(core.settings.browser_ws_url, proxy_url, vault, saved.get("storage_state")) as bs:
        return _step(bs)


def run_browser_tool(
    core: Core,
    run_id: str,
    *,
    session_factory: SessionFactory | None = None,
    limiter: BrowserLimiter | None = None,
    warm_pool: WarmSessionPool | None = None,
) -> str:
    """Execute one queued `queue='browser'` ToolRun safely and idempotently (R2, G65, T1.3)."""
    with core.db.session() as s:
        row = s.scalars(select(ToolRun).where(ToolRun.id == run_id).with_for_update()).one_or_none()
        if row is None or row.status != "queued":
            return row.status if row else "missing"
        row.status, row.started_at = "running", core.clock()
        lab_id, owner_id, session_id, tool, task_ref = row.lab_id, row.owner_id, row.session_id, row.tool, row.task_ref
        args = dict(row.args)
    events.publish(core, lab_id, "tool_run.updated", owner=owner_id, session=session_id, run=run_id, status="running")

    factory = session_factory or _default_factory
    guard = limiter or _limiter_for(core)
    active_pool = warm_pool if warm_pool is not None else (_pool_for(core) if session_factory is None else None)
    scope_checker = _build_scope_checker(core, owner_id, lab_id)
    summary: dict[str, Any] = {}
    result_ref = ""
    artifact_refs: list[str] = []
    error = ""
    try:
        lockfree_res = _try_lockfree_pause_control(active_pool, session_id, tool, args)
        if lockfree_res is not None:
            summary, result_ref, artifact_refs = _store_artifacts(core, tool, args, lockfree_res)
        else:
            vault_secret = core.settings.vault_secret()
            vault_store = VaultStore.from_core(core)
            with guard.slot(owner_id):
                vault = vault_store.load(session_id) if session_id else Vault()
                saved = _load_browser_state(core.settings.vaults_dir_path, vault_secret, session_id or "")
                raw_result, initiators, meta_entries, next_state = _execute_browser_session(
                    core, run_id, session_id, tool, args, vault, saved, factory, active_pool, scope_checker,
                )
                if session_id:
                    if len(vault):
                        vault_store.save(session_id, vault)
                    _save_browser_state(core.settings.vaults_dir_path, vault_secret, session_id, next_state)
            _enrich_flows(core, run_id, initiators, meta_entries)
            summary, result_ref, artifact_refs = _store_artifacts(core, tool, args, raw_result)
    except Exception as e:
        error = _friendly_error(tool, e)
        log.error("browser tool run %s (%s) failed: %s", run_id, tool, error)

    with core.db.session() as s:
        row = s.scalars(select(ToolRun).where(ToolRun.id == run_id).with_for_update()).one_or_none()
        if row is None:
            return "missing"
        final_status = "cancelled" if row.status == "cancelled" else ("failed" if error else "completed")
        row.status = final_status
        if final_status != "cancelled":
            row.error, row.result_ref, row.finished_at = error, result_ref, core.clock()
            if final_status == "completed" and summary.get("screenshot_ref"):
                row.args = {**(row.args or {}), "_screenshot": str(summary["screenshot_ref"])}
        elif row.finished_at is None:
            row.finished_at = core.clock()
        if final_status == "completed" and session_id:
            for sha in artifact_refs:
                agent_sessions.record_artifact(s, session_id, sha)
            if task_ref:
                agent_plans.record_result(s, session_id, task_ref, f"tool_run:{run_id}")
    events.publish(
        core, lab_id, "tool_run.updated", owner=owner_id, session=session_id, run=run_id, tool=tool,
        status=final_status, summary=summary, error=error,
    )
    if session_id:
        agent_sessions.resume_after_run(core, run_id)
    return final_status


CONSOLIDATED_BROWSER_TOOLS = _CONSOLIDATED_BROWSER_TOOLS
