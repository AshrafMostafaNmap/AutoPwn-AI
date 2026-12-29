"""Pure Chrome DevTools data builders: ARIA snapshots, CDP initiators, vaulting, and IDOR diffing (T12.2, T12.4)."""
from __future__ import annotations

import json
from collections import deque
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from ..domain.redaction import Redactor
from ..domain.vault import Vault
from . import checks

MAX_SNAPSHOT_NODES = 300
MAX_INITIATORS = 2000
MAX_NETWORK_META = 500
MAX_REALTIME_EVENTS = 200
MAX_REALTIME_PAYLOAD_BYTES = 2048


def canonicalize_url(url: str) -> str:
    """RFC-3986 normalization for linking CDP initiators to proxy HttpFlow URLs."""
    raw = str(url or "").strip()
    if not raw:
        return ""
    parts = urlsplit(raw)
    if not parts.scheme or not parts.netloc:
        return raw.split("#", 1)[0]
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower()
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    try:
        port = parts.port
    except ValueError:
        port = None
    default_port = (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
    netloc = host if (port is None or default_port) else f"{host}:{port}"
    path = parts.path or "/"
    if len(path) > 1 and path.endswith("/"):
        path = path.rstrip("/")
    return urlunsplit((scheme, netloc, path, parts.query, ""))


def format_aria_snapshot(
    elements: list[dict[str, Any]],
    *,
    url: str = "",
    title: str = "",
    max_nodes: int = MAX_SNAPSHOT_NODES,
) -> dict[str, Any]:
    """Compact raw interactive DOM/ARIA nodes into bounded `@eN` refs for the AI model."""
    total = len(elements)
    capped = elements[:max_nodes]
    out: list[dict[str, Any]] = []
    for idx, el in enumerate(capped, start=1):
        raw_ref = str(el.get("ref") or f"e{idx}")
        ref = raw_ref if raw_ref.startswith("@") else f"@{raw_ref}"
        entry: dict[str, Any] = {
            "ref": ref,
            "tag": str(el.get("tag", ""))[:32],
            "visible": bool(el.get("visible", True)),
        }
        for key in ("role", "type", "name", "href", "action"):
            val = str(el.get(key) or "").strip()
            if val:
                entry[key] = val[:160]
        text = str(el.get("text") or "").strip()
        if text:
            entry["text"] = text[:80]
        out.append(entry)
    return {
        "url": url,
        "title": title[:160],
        "total": total,
        "truncated": total > max_nodes,
        "elements": out,
    }


def _is_sensitive_storage(key: str, value: str) -> bool:
    if checks.JWT.search(value):
        return True
    if checks.SENSITIVE_KEY.search(key) and len(value) >= 8:
        return True
    if len(value) >= 32 and " " not in value and not value.startswith(("http://", "https://", "/")):
        return True
    return False


def vault_storage(
    cookies: list[dict[str, Any]],
    local_storage: dict[str, str],
    session_storage: dict[str, str],
    vault: Vault,
    *,
    origin: str = "",
) -> dict[str, Any]:
    """Replace all cookie values and sensitive storage values with `«secret:...»` placeholders (T12.4, N5)."""
    redactor = Redactor(vault)
    safe_cookies: list[dict[str, Any]] = []
    for c in cookies:
        raw_val = str(c.get("value") or "")
        name = str(c.get("name") or "")
        placeholder = vault.tokenize(raw_val, kind="cookie", hint=name, origin=origin) if raw_val else ""
        safe_cookies.append({
            "name": name,
            "value": placeholder,
            "length": len(raw_val),
            "domain": str(c.get("domain") or ""),
            "path": str(c.get("path") or "/"),
            "httpOnly": bool(c.get("httpOnly", False)),
            "secure": bool(c.get("secure", False)),
            "sameSite": str(c.get("sameSite") or ""),
        })

    def _scrub_map(area: str, items: dict[str, str]) -> dict[str, str]:
        cleaned: dict[str, str] = {}
        for k, v in (items or {}).items():
            key, val = str(k), str(v)
            if _is_sensitive_storage(key, val):
                cleaned[key] = vault.tokenize(val, kind="storage", hint=f"{area}:{key}", origin=origin)
            else:
                cleaned[key] = redactor.scrub(val, origin=origin)[:500]
        return cleaned

    return {
        "cookies": safe_cookies,
        "localStorage": _scrub_map("localStorage", local_storage),
        "sessionStorage": _scrub_map("sessionStorage", session_storage),
    }


class RealtimeEventBuffer:
    """Bounded passive ring buffers for CDP WebSocket frames and EventSource (SSE) messages."""

    def __init__(self, redactor: Redactor | None = None, *, max_entries: int = MAX_REALTIME_EVENTS):
        self._redactor = redactor
        self._max = max(1, int(max_entries))
        self._ws: deque[dict[str, Any]] = deque(maxlen=self._max)
        self._sse: deque[dict[str, Any]] = deque(maxlen=self._max)

    def set_redactor(self, redactor: Redactor) -> None:
        self._redactor = redactor

    def _scrub_clip(self, raw: str) -> tuple[str, bool]:
        text = str(self._redactor.scrub(raw)) if self._redactor is not None else raw
        encoded = text.encode("utf-8", errors="replace")
        if len(encoded) <= MAX_REALTIME_PAYLOAD_BYTES:
            return text, False
        return encoded[:MAX_REALTIME_PAYLOAD_BYTES].decode("utf-8", errors="ignore"), True

    def on_ws_frame(self, direction: str, params: dict[str, Any]) -> None:
        resp = params.get("response") or {}
        payload, truncated = self._scrub_clip(str(resp.get("payloadData") or ""))
        self._ws.append({
            "direction": "sent" if direction == "sent" else "received",
            "request_id": str(params.get("requestId") or ""),
            "timestamp": params.get("timestamp"),
            "opcode": int(resp.get("opcode") or 0),
            "payload": payload,
            "truncated": truncated,
        })

    def on_sse_message(self, params: dict[str, Any]) -> None:
        data, truncated = self._scrub_clip(str(params.get("data") or ""))
        self._sse.append({
            "request_id": str(params.get("requestId") or ""),
            "timestamp": params.get("timestamp"),
            "event_name": str(params.get("eventName") or "")[:120],
            "event_id": str(params.get("eventId") or "")[:120],
            "data": data,
            "truncated": truncated,
        })

    def ws_frames(self, *, limit: int = MAX_REALTIME_EVENTS) -> list[dict[str, Any]]:
        cap = max(1, min(int(limit or MAX_REALTIME_EVENTS), self._max))
        return list(self._ws)[-cap:]

    def sse_messages(self, *, limit: int = MAX_REALTIME_EVENTS) -> list[dict[str, Any]]:
        cap = max(1, min(int(limit or MAX_REALTIME_EVENTS), self._max))
        return list(self._sse)[-cap:]

    def clear(self) -> None:
        self._ws.clear()
        self._sse.clear()


class InitiatorTracker:
    """Tracks CDP `Network.requestWillBeSent` / `responseReceived` metadata (bounded, zero body buffer)."""

    def __init__(self, max_entries: int = MAX_INITIATORS, max_meta: int = MAX_NETWORK_META):
        self._max = max_entries
        self._by_url: dict[str, dict[str, Any]] = {}
        self._meta: deque[dict[str, Any]] = deque(maxlen=max(1, int(max_meta)))
        self._by_req_id: dict[str, dict[str, Any]] = {}

    def on_request_will_be_sent(self, params: dict[str, Any]) -> None:
        req = params.get("request") or {}
        raw_url = str(req.get("url") or "")
        url = canonicalize_url(raw_url)
        if not url:
            return
        init = params.get("initiator") or {}
        frames = ((init.get("stack") or {}).get("callFrames") or [])[:5]
        top = frames[0] if frames else {}
        initiator: dict[str, Any] = {
            "type": str(init.get("type") or "other"),
            "script_url": str(top.get("url") or init.get("url") or ""),
            "line": int(top.get("lineNumber") if top.get("lineNumber") is not None else init.get("lineNumber") or 0),
            "column": int(top.get("columnNumber") or 0),
            "function": str(top.get("functionName") or ""),
            "stack_top": [
                {"function": str(f.get("functionName") or ""), "url": str(f.get("url") or ""),
                 "line": int(f.get("lineNumber") or 0)}
                for f in frames
            ],
        }
        ts = params.get("wallTime") if params.get("wallTime") is not None else params.get("timestamp")
        timing: dict[str, Any] = {}
        if params.get("timestamp") is not None:
            timing["request_ts"] = params.get("timestamp")
        if params.get("wallTime") is not None:
            timing["wall_time"] = params.get("wallTime")
        entry: dict[str, Any] = {
            **initiator,
            "resource_type": str(params.get("type") or ""),
            "timing": timing,
            "initiator": initiator,
            "from_sw": False,
            "from_cache": False,
        }
        if len(self._by_url) >= self._max and url not in self._by_url:
            self._by_url.pop(next(iter(self._by_url)))
        self._by_url[url] = entry
        req_id = str(params.get("requestId") or "")
        meta_row: dict[str, Any] = {
            "request_id": req_id,
            "url": raw_url[:400],
            "canonical_url": url,
            "method": str(req.get("method") or "GET").upper(),
            "resource_type": str(params.get("type") or ""),
            "status": 0,
            "protocol": "",
            "mime": "",
            "security_state": "",
            "ts": float(ts) if isinstance(ts, (int, float)) else None,
            "timing": timing,
            "initiator": initiator,
            "from_sw": False,
            "from_cache": False,
        }
        self._meta.append(meta_row)
        if req_id:
            if len(self._by_req_id) >= self._meta.maxlen:  # type: ignore[operator]
                self._by_req_id.pop(next(iter(self._by_req_id)))
            self._by_req_id[req_id] = meta_row

    def on_response_received(self, params: dict[str, Any]) -> None:
        resp = params.get("response") or {}
        req_id = str(params.get("requestId") or "")
        url = canonicalize_url(str(resp.get("url") or ""))
        from_sw = bool(resp.get("fromServiceWorker", False))
        from_cache = bool(resp.get("fromDiskCache", False) or resp.get("fromPrefetchCache", False))
        resp_timing = resp.get("timing") if isinstance(resp.get("timing"), dict) else {}
        target = self._by_req_id.get(req_id) if req_id else None
        if target is None and url:
            target = next((m for m in reversed(self._meta) if m["canonical_url"] == url), None)
        if target is not None:
            target["status"] = int(resp.get("status") or target["status"] or 0)
            target["protocol"] = str(resp.get("protocol") or target["protocol"])
            target["mime"] = str(resp.get("mimeType") or target["mime"])
            target["security_state"] = str(resp.get("securityState") or target["security_state"])
            target["from_sw"] = from_sw
            target["from_cache"] = from_cache
            if resp_timing:
                target["timing"] = {**target["timing"], **resp_timing}
        if url and url in self._by_url:
            cur = self._by_url[url]
            cur["from_sw"] = from_sw
            cur["from_cache"] = from_cache
            if resp_timing:
                cur["timing"] = {**cur["timing"], **resp_timing}

    def for_url(self, url: str) -> dict[str, Any] | None:
        return self._by_url.get(canonicalize_url(url))

    def recent_requests(self, *, limit: int = MAX_NETWORK_META) -> list[dict[str, Any]]:
        cap = max(1, min(int(limit or MAX_NETWORK_META), int(self._meta.maxlen or MAX_NETWORK_META)))
        return [dict(m) for m in list(self._meta)[-cap:]]

    def clear(self) -> None:
        self._by_url.clear()
        self._meta.clear()
        self._by_req_id.clear()

    def snapshot(self) -> dict[str, dict[str, Any]]:
        return dict(self._by_url)


def _flow_field(flow: Any, key: str, default: Any = None) -> Any:
    if isinstance(flow, dict):
        return flow.get(key, default)
    return getattr(flow, key, default)


def correlate_network_with_flows(
    meta_entries: list[dict[str, Any]],
    flows: list[Any],
    *,
    tool_run_id: str = "",
    max_delta_s: float = 30.0,
) -> list[dict[str, Any]]:
    """Join bounded CDP network metadata to mitmproxy HttpFlows by (canonical_url, method, closest_ts)."""
    by_key: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for entry in meta_entries:
        c_url = canonicalize_url(str(entry.get("canonical_url") or entry.get("url") or ""))
        method = str(entry.get("method") or "GET").upper()
        if c_url:
            by_key.setdefault((c_url, method), []).append(entry)
    matches: list[dict[str, Any]] = []
    for flow in flows:
        if tool_run_id and str(_flow_field(flow, "tool_run_id") or "") != tool_run_id:
            continue
        f_url = canonicalize_url(str(_flow_field(flow, "url") or ""))
        f_method = str(_flow_field(flow, "method") or "GET").upper()
        cands = by_key.get((f_url, f_method)) or []
        if not cands:
            continue
        f_ts = _flow_field(flow, "ts")
        chosen = _pick_closest_meta(cands, f_ts, max_delta_s=max_delta_s)
        if chosen is not None:
            matches.append({
                "flow_id": _flow_field(flow, "id"),
                "url": f_url,
                "method": f_method,
                "network": dict(chosen),
            })
    return matches


def _pick_closest_meta(
    candidates: list[dict[str, Any]],
    flow_ts: Any,
    *,
    max_delta_s: float,
) -> dict[str, Any] | None:
    if not isinstance(flow_ts, (int, float)):
        return candidates[-1]
    best: dict[str, Any] | None = None
    best_delta: float | None = None
    for cand in candidates:
        c_ts = cand.get("ts")
        if not isinstance(c_ts, (int, float)):
            if best is None:
                best = cand
            continue
        delta = abs(float(c_ts) - float(flow_ts))
        if delta <= max_delta_s and (best_delta is None or delta < best_delta):
            best = cand
            best_delta = delta
    return best if best is not None else (candidates[-1] if all(not isinstance(c.get("ts"), (int, float)) for c in candidates) else None)


def _json_keys(text: str) -> set[str]:
    try:
        parsed = json.loads(text)
    except (ValueError, TypeError):
        return set()
    if isinstance(parsed, dict):
        return {str(k) for k in parsed}
    if isinstance(parsed, list) and parsed and isinstance(parsed[0], dict):
        return {str(k) for k in parsed[0]}
    return set()


def diff_context_results(ctx_a: dict[str, Any], ctx_b: dict[str, Any]) -> dict[str, Any]:
    """Compare two browser contexts fetching the same URL to surface IDOR / broken access control."""
    status_a, status_b = int(ctx_a.get("status") or 0), int(ctx_b.get("status") or 0)
    body_a, body_b = str(ctx_a.get("body") or ""), str(ctx_b.get("body") or "")
    keys_a, keys_b = _json_keys(body_a), _json_keys(body_b)
    same_status = status_a == status_b
    same_body = bool(body_a) and body_a.strip() == body_b.strip()
    length_delta = abs(len(body_a) - len(body_b))
    near_same = bool(body_a) and len(body_a) >= 20 and length_delta <= max(16, int(len(body_a) * 0.05))
    potential_idor = status_a == 200 and status_b == 200 and (same_body or (near_same and keys_a == keys_b))
    return {
        "context_a": {"label": str(ctx_a.get("label") or "a"), "status": status_a,
                      "final_url": str(ctx_a.get("final_url") or ""), "bytes": len(body_a)},
        "context_b": {"label": str(ctx_b.get("label") or "b"), "status": status_b,
                      "final_url": str(ctx_b.get("final_url") or ""), "bytes": len(body_b)},
        "same_status": same_status,
        "same_body": same_body,
        "length_delta": length_delta,
        "json_keys_only_a": sorted(keys_a - keys_b)[:40],
        "json_keys_only_b": sorted(keys_b - keys_a)[:40],
        "potential_idor": potential_idor,
    }


def extract_js_surface_deterministic(page_url: str, scripts: list[dict[str, str]]) -> dict[str, Any]:
    """Deterministic DevTools Sources analysis: endpoints, source maps, vulnerable libs, redacted secrets."""
    endpoints: set[str] = set()
    source_maps: list[dict[str, str]] = []
    vuln_libs: list[dict[str, Any]] = []
    secrets_found: list[dict[str, Any]] = []
    for item in scripts:
        s_url = str(item.get("url") or "")
        body = str(item.get("body") or "")
        endpoints.update(checks.endpoints_in(body))
        if smap := checks.source_map_ref(body):
            source_maps.append({"script": s_url, "map": smap})
        for issue in checks.script_issues(page_url, s_url, body):
            if issue.class_id == "vulnerable_js_library":
                vuln_libs.append(issue.as_dict())
            elif issue.class_id == "secret_in_client_code":
                secrets_found.append({"kind": issue.param, "script": s_url, "note": issue.note, "evidence": issue.evidence})
    return {
        "script_count": len(scripts),
        "endpoints": sorted(endpoints)[:200],
        "source_maps": source_maps[:50],
        "vulnerable_libs": vuln_libs[:50],
        "secrets": secrets_found[:50],
    }
