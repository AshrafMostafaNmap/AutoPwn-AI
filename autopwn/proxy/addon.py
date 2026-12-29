"""Thin mitmproxy addon and runner for the AutoPwn HTTP proxy container (T11.1, 04 §6).

mitmproxy is imported lazily inside the runtime hooks/runner so the rest of the package and the
unit/service test suite never require the optional `[proxy]` extra. Hooks are async and offload
blocking DB/DNS/FileStore work to threads so mitmproxy's event loop stays responsive.
"""
from __future__ import annotations

import asyncio
import ipaddress
import logging
import threading
import time
from collections import OrderedDict
from typing import Any

from ..domain.vault import Vault
from ..services import proxy as proxy_svc
from ..services import system
from ..services.core import Core
from ..services.errors import Conflict
from ..services.vault_store import VaultStore
from ..settings import Settings
from .gate import ProxyDecision, ProxyGate

log = logging.getLogger(__name__)
_REWRITE_STRIP_HEADERS = frozenset({
    "transfer-encoding", "connection", "keep-alive", "proxy-connection", "upgrade", "content-length",
})


def _h1_framing_error(req: Any, headers: list[tuple[str, str]]) -> str:
    """Reject ambiguous RFC 9112 §6.1/§6.3 HTTP/1.x framing (dual TE+CL or non-final chunked)."""
    proto = str(getattr(req, "http_version", "HTTP/1.1") or "HTTP/1.1").upper()
    if not proto.startswith("HTTP/1"):
        return ""
    te_vals = [v for k, v in headers if k.lower() == "transfer-encoding"]
    has_cl = any(k.lower() == "content-length" for k, _ in headers)
    if te_vals and has_cl:
        return "conflicting Transfer-Encoding and Content-Length headers"
    if te_vals:
        tokens = [tok.strip().lower() for raw in te_vals for tok in raw.split(",") if tok.strip()]
        if not tokens or tokens[-1] != "chunked" or tokens.count("chunked") > 1:
            return "invalid Transfer-Encoding header"
    return ""


def _rewrite_request_headers(
    req: Any, orig_host: str, egress_headers: list[tuple[str, str]],
    orig_headers: list[tuple[str, str]], egress_body: bytes, orig_body: bytes,
) -> None:
    had_framing = any(k.lower() in ("content-length", "transfer-encoding") for k, _ in orig_headers)
    req.headers.clear()
    for k, v in egress_headers:
        if k.lower() not in _REWRITE_STRIP_HEADERS:
            req.headers.add(k, v)
    req.headers["Host"] = orig_host
    final_body = egress_body if egress_body != orig_body else orig_body
    if egress_body != orig_body:
        req.raw_content = egress_body
    if final_body or had_framing:
        req.headers["Content-Length"] = str(len(final_body))


def _decode_headers(fields: Any) -> list[tuple[str, str]]:
    return [(k.decode("latin-1"), v.decode("latin-1")) for k, v in fields]


def _strip_host_port(host: str) -> str:
    raw = (host or "").strip()
    if raw.startswith("["):
        end = raw.find("]")
        return raw[1:end] if end > 0 else raw.strip("[]")
    if raw.count(":") == 1:
        return raw.split(":", 1)[0]
    return raw


def _is_ip_literal(host: str) -> bool:
    clean = _strip_host_port(host)
    if not clean:
        return False
    try:
        ipaddress.ip_address(clean)
        return True
    except ValueError:
        return False


def _preserve_sni(flow: Any, orig_host: str) -> None:
    """Keep domain SNI intact when dialing an IP-pinned HTTPS virtual host."""
    host_only = _strip_host_port(orig_host)
    if not host_only or _is_ip_literal(host_only):
        return
    server_conn = getattr(flow, "server_conn", None)
    if server_conn is not None:
        try:
            server_conn.sni = host_only
        except Exception:
            pass


def _proxy_options(cfg: Settings) -> dict[str, Any]:
    confdir = cfg.proxy_conf_dir_path
    confdir.mkdir(parents=True, exist_ok=True)
    return {
        "listen_host": cfg.host,
        "listen_port": cfg.proxy_port,
        "ssl_insecure": True,
        "confdir": str(confdir),
    }


class AutoPwnAddon:
    """mitmproxy addon: authenticates CONNECT and HTTP requests, pins verified IP, preserves Host."""

    def __init__(
        self,
        gate: ProxyGate,
        vault_store: VaultStore | None = None,
        *,
        max_vaults: int = 256,
        max_tunnels: int = 1024,
        cache_ttl_s: float = 1800.0,
    ):
        self.gate = gate
        self._max_vaults = max(1, max_vaults)
        self._max_tunnels = max(1, max_tunnels)
        self._cache_ttl_s = max(1.0, cache_ttl_s)
        self._tunnels: OrderedDict[str, tuple[str, float]] = OrderedDict()
        self._tunnel_lock = threading.Lock()
        self._vaults: OrderedDict[str, tuple[Vault, float]] = OrderedDict()
        self._vault_mtimes: dict[str, tuple[int, int]] = {}
        self._vault_saved_len: dict[str, int] = {}
        self._vault_lock = threading.Lock()
        self._vault_store = vault_store or self._default_vault_store(gate)
        orig_vault_for = self.gate.vault_for
        if orig_vault_for is None:
            self.gate.vault_for = self._session_vault
        elif orig_vault_for(None) is None:
            self.gate.vault_for = lambda sid: orig_vault_for(sid) or self._session_vault(sid)

    @staticmethod
    def _default_vault_store(gate: ProxyGate) -> VaultStore | None:
        try:
            return VaultStore.from_core(gate.core)
        except Exception:
            return None

    def _prune_vaults_locked(self, now: float) -> None:
        cutoff = now - self._cache_ttl_s
        for sid in [k for k, (_v, ts) in self._vaults.items() if ts < cutoff]:
            self._vaults.pop(sid, None)
            self._vault_mtimes.pop(sid, None)
            self._vault_saved_len.pop(sid, None)
        while len(self._vaults) > self._max_vaults:
            evicted, _ = self._vaults.popitem(last=False)
            self._vault_mtimes.pop(evicted, None)
            self._vault_saved_len.pop(evicted, None)

    def _prune_tunnels_locked(self, now: float) -> None:
        cutoff = now - self._cache_ttl_s
        for key in [k for k, (_rid, ts) in self._tunnels.items() if ts < cutoff]:
            self._tunnels.pop(key, None)
        while len(self._tunnels) > self._max_tunnels:
            self._tunnels.popitem(last=False)

    def _set_tunnel(self, key: str, run_id: str, _ctx: proxy_svc.ProxyRunContext | None = None) -> None:
        now = time.monotonic()
        with self._tunnel_lock:
            self._tunnels[key] = (run_id, now)
            self._tunnels.move_to_end(key)
            self._prune_tunnels_locked(now)

    def _get_tunnel(self, key: str) -> str | None:
        with self._tunnel_lock:
            entry = self._tunnels.get(key)
            if entry is None:
                return None
            run_id, ts = entry
            now = time.monotonic()
            if now - ts > self._cache_ttl_s:
                self._tunnels.pop(key, None)
                return None
            self._tunnels[key] = (run_id, now)
            self._tunnels.move_to_end(key)
            return run_id

    def _session_vault(self, session_id: str | None) -> Vault | None:
        if not session_id:
            return None
        with self._vault_lock:
            now = time.monotonic()
            self._prune_vaults_locked(now)
            existing = self._vaults.get(session_id)
            if self._vault_store is not None:
                try:
                    path = self._vault_store.path_for(session_id)
                    sig = (path.stat().st_mtime_ns, path.stat().st_size) if path.is_file() else (0, 0)
                    if existing is None or self._vault_mtimes.get(session_id) != sig:
                        loaded = self._vault_store.load(session_id)
                        if existing is not None:
                            loaded.merge_from(existing[0])
                        self._vaults[session_id] = (loaded, now)
                        self._vault_mtimes[session_id] = sig
                    else:
                        self._vaults[session_id] = (existing[0], now)
                    self._vaults.move_to_end(session_id)
                    self._prune_vaults_locked(now)
                    return self._vaults[session_id][0]
                except Exception:
                    log.warning("vault load failed for session %s; falling back to memory", session_id, exc_info=True)
            vault = existing[0] if existing is not None else Vault()
            self._vaults[session_id] = (vault, now)
            self._vaults.move_to_end(session_id)
            self._prune_vaults_locked(now)
            return vault

    def persist_session_vault(self, session_id: str | None) -> None:
        """Persist any newly captured session secrets back to the shared VaultStore."""
        if not session_id or self._vault_store is None:
            return
        with self._vault_lock:
            entry = self._vaults.get(session_id)
            vault = entry[0] if entry is not None else None
            if vault is None or not len(vault):
                return
            snap_version = vault.version
            if self._vault_saved_len.get(session_id) == snap_version:
                return
        try:
            merged = self._vault_store.save(session_id, vault)
            path = self._vault_store.path_for(session_id)
            sig = (path.stat().st_mtime_ns, path.stat().st_size) if path.is_file() else None
        except Conflict as exc:
            if exc.code == "lock_timeout":
                log.warning("vault save lock timeout for session %s; keeping secrets in memory to retry", session_id)
                return
            log.warning("vault save conflict for session %s (%s)", session_id, exc.code)
            return
        except Exception:
            log.warning("vault save failed for session %s", session_id, exc_info=True)
            return
        with self._vault_lock:
            cur = self._vaults.get(session_id)
            if cur is not None:
                cur_vault = cur[0]
                unchanged = cur_vault.version == snap_version
                if merged is not None and merged is not cur_vault:
                    cur_vault.merge_from(merged)
                if unchanged:
                    self._vault_saved_len[session_id] = cur_vault.version
            if sig is not None and session_id in self._vaults:
                self._vault_mtimes[session_id] = sig

    def _conn_key(self, flow: Any) -> str:
        conn = getattr(flow, "client_conn", None)
        conn_id = getattr(conn, "id", None) if conn is not None else None
        return conn_id if isinstance(conn_id, str) and conn_id else ""

    def _deny(self, flow: Any, decision: ProxyDecision) -> None:
        from mitmproxy import http
        headers: dict[str, str] = {}
        if decision.status_code == 407:
            headers["Proxy-Authenticate"] = 'Basic realm="AutoPwn"'
        elif decision.status_code == 400:
            headers["Connection"] = "close"
        flow.response = http.Response.make(decision.status_code, decision.reason.encode("utf-8"), headers)

    async def http_connect(self, flow: Any) -> None:
        """Gate CONNECT tunnels with HMAC auth + resolved-IP scope before any upstream socket opens."""
        req = flow.request
        raw_port = getattr(req, "port", 443)
        try:
            port = int(raw_port)
        except (TypeError, ValueError):
            self._deny(flow, ProxyDecision(False, 403, "invalid tunnel port"))
            return
        if not (1 <= port <= 65535):
            self._deny(flow, ProxyDecision(False, 403, "invalid tunnel port"))
            return
        auth = req.headers.get("Proxy-Authorization", "")
        decoded = _decode_headers(req.headers.fields)
        try:
            decision, _, _ = await asyncio.to_thread(
                self.gate.check_request, auth, "CONNECT", req.pretty_url, req.host, decoded, b"",
            )
        except Exception:
            log.exception("proxy http_connect gate error")
            self._deny(flow, ProxyDecision(False, 502, "proxy gate error"))
            return
        if not decision.allowed or decision.ctx is None:
            self._deny(flow, decision)
            return
        # Bind authenticated run context to this client connection for inner HTTPS requests.
        if key := self._conn_key(flow):
            self._set_tunnel(key, decision.ctx.run_id, decision.ctx)
        orig_host = req.headers.get("Host", req.host)
        req.host = decision.ip
        req.headers["Host"] = orig_host
        _preserve_sni(flow, orig_host)

    def _check_tunnel_request(
        self,
        conn_key: str,
        run_id: str,
        method: str,
        url: str,
        host: str,
        decoded: list[tuple[str, str]],
        body: bytes,
    ) -> tuple[ProxyDecision, list[tuple[str, str]], bytes]:
        # Re-validate every tunnel request against DB state (cancelled/completed runs, locks, windows).
        ctx = proxy_svc.lookup_run(self.gate.core, run_id)
        if ctx is None:
            if not run_id.startswith(proxy_svc.SESSION_RUN_PREFIX) or not proxy_svc.session_active(self.gate.core, run_id):
                with self._tunnel_lock:
                    self._tunnels.pop(conn_key, None)
            return ProxyDecision(False, 403, "unknown or inactive run"), [], b""
        self._set_tunnel(conn_key, run_id)
        return self.gate.check_context_request(ctx, method, url, host, decoded, body)

    async def request(self, flow: Any) -> None:
        req = flow.request
        decoded = _decode_headers(req.headers.fields)
        if framing_err := _h1_framing_error(req, decoded):
            decision = ProxyDecision(False, 400, framing_err)
            flow.metadata["autopwn_decision"] = decision
            self._deny(flow, decision)
            return
        auth = req.headers.get("Proxy-Authorization", "")
        verified_host = req.host
        orig_host = req.headers.get("Host", req.host) or req.host
        orig_body = req.raw_content or b""
        conn_key = self._conn_key(flow)
        tunnel_run_id = self._get_tunnel(conn_key) if (conn_key and not auth) else None
        try:
            if tunnel_run_id is not None:
                decision, egress_headers, egress_body = await asyncio.to_thread(
                    self._check_tunnel_request, conn_key, tunnel_run_id,
                    req.method, req.pretty_url, req.host, decoded, orig_body,
                )
            else:
                decision, egress_headers, egress_body = await asyncio.to_thread(
                    self.gate.check_request, auth,
                    req.method, req.pretty_url, req.host, decoded, orig_body,
                )
        except Exception:
            log.exception("proxy request gate error")
            decision = ProxyDecision(False, 502, "proxy gate error")
            flow.metadata["autopwn_decision"] = decision
            self._deny(flow, decision)
            return
        flow.metadata["autopwn_decision"] = decision
        flow.metadata["autopwn_started"] = time.monotonic()
        flow.metadata["autopwn_orig_host"] = verified_host
        if not decision.allowed:
            self._deny(flow, decision)
            return
        # Pin destination IP FIRST (mitmproxy overwrites Host on req.host assignment), then restore Host.
        req.host = decision.ip
        _rewrite_request_headers(req, orig_host, egress_headers, decoded, egress_body, orig_body)
        _preserve_sni(flow, orig_host)

    async def response(self, flow: Any) -> None:
        decision: ProxyDecision | None = flow.metadata.get("autopwn_decision")
        if decision is None or not decision.allowed or decision.ctx is None:
            return
        started = flow.metadata.get("autopwn_started")
        duration_ms = int((time.monotonic() - started) * 1000) if started is not None else None
        req, resp = flow.request, flow.response
        orig_host = flow.metadata.get("autopwn_orig_host") or req.headers.get("Host", req.host)
        req_hdrs = _decode_headers(req.headers.fields)
        resp_hdrs = _decode_headers(resp.headers.fields)
        await asyncio.to_thread(
            self.gate.record_response, decision,
            method=req.method, url=req.pretty_url, host=orig_host,
            status=resp.status_code, req_headers=req_hdrs, resp_headers=resp_hdrs,
            req_body=req.raw_content or b"", resp_body=resp.raw_content or b"", duration_ms=duration_ms,
        )
        if decision.ctx.session_id:
            await asyncio.to_thread(self.persist_session_vault, decision.ctx.session_id)

    def client_disconnected(self, client: Any) -> None:
        conn_id = getattr(client, "id", None)
        if isinstance(conn_id, str) and conn_id:
            with self._tunnel_lock:
                self._tunnels.pop(conn_id, None)


def _start_heartbeat(core: Core) -> threading.Event:
    stop = threading.Event()

    def tell() -> None:
        while not stop.is_set():
            try:
                system.alive(core, "proxy")
            except Exception:
                log.warning("proxy heartbeat failed", exc_info=True)
            stop.wait(30)

    threading.Thread(target=tell, daemon=True).start()
    return stop


def run(settings: Settings | None = None) -> int:
    """Start mitmproxy with AutoPwnAddon on settings.host:settings.proxy_port."""
    from mitmproxy import options
    from mitmproxy.tools.dump import DumpMaster

    cfg = settings or Settings.from_env()
    core = Core.open(cfg)
    stop = _start_heartbeat(core)

    async def _serve() -> None:
        opts = options.Options(**_proxy_options(cfg))
        master = DumpMaster(opts, with_termlog=False, with_dumper=False)
        master.addons.add(AutoPwnAddon(ProxyGate(core)))
        await master.run()

    try:
        asyncio.run(_serve())
    finally:
        stop.set()
    return 0
