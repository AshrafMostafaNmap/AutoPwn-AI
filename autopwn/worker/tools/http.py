"""HTTP request, replay, and mutated-replay handlers for agent worker tools (T0.12)."""
from __future__ import annotations

import difflib
import hashlib
import json
import re
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from ...db.findings import Origin
from ...domain.redaction import Redactor
from ...domain.scope import Scope
from ...domain.vault import canonical_origin
from ...services import proxy as proxy_svc
from ...services import tool_runs
from ...services.core import Core
from .runner import Outcome, _load_vault, _owner, _save_session_vault_if_changed, get_governor
from .scanners import _assert_url_hosts_allowed

_REPLAY_SKIP_HEADERS = frozenset({"host", "content-length", "transfer-encoding", "proxy-authorization", "proxy-connection"})
_REPLAY_MUTATION_KEYS = ("method", "path", "headers", "set_headers", "remove_headers", "body")
_HEADER_KEY_RX = re.compile(r"^[A-Za-z0-9-]+$")
_ALLOWED_HTTP_VERBS = frozenset({"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"})


def _resolve_http_url(args: dict, ips: list[str], *, use_proxy: bool) -> tuple[str, str]:
    """Return (request_url, host_header). Validates any supplied `url` host against validated targets."""
    ip = ips[0]
    fallback_host = (args.get("targets") or [args.get("target", "")])[0]
    raw_url = str(args.get("url") or "").strip()
    if raw_url:
        _assert_url_hosts_allowed([raw_url], args, ips)
        parts = urlsplit(raw_url)
        scheme = parts.scheme.lower()
        host = parts.hostname or fallback_host or ip
        port = parts.port or (443 if scheme == "https" else 80)
        path = parts.path or "/"
        query_items = parse_qsl(parts.query, keep_blank_values=True)
    else:
        scheme = "https" if args.get("tls") or str(args.get("port")) in ("443", "8443") else "http"
        host = fallback_host or ip
        port = args.get("port") or (443 if scheme == "https" else 80)
        raw_path = str(args.get("path", "/"))
        raw_path = raw_path if raw_path.startswith("/") else "/" + raw_path
        pp = urlsplit(raw_path)
        path = pp.path or "/"
        query_items = parse_qsl(pp.query, keep_blank_values=True)
    if isinstance(args.get("params"), dict):
        for k, v in args["params"].items():
            query_items.append((str(k), str(v)))
    url_host = (host or ip) if use_proxy else ip
    netloc_host = f"[{url_host}]" if ":" in url_host and not url_host.startswith("[") else url_host
    query = urlencode(query_items, doseq=True)
    return urlunsplit((scheme, f"{netloc_host}:{port}", path, query, "")), (host or ip)


def _encode_http_body(args: dict, headers: dict[str, str]) -> bytes | None:
    if args.get("body_bytes") is not None:
        return args["body_bytes"]
    if args.get("json") is not None:
        if not any(k.lower() == "content-type" for k in headers):
            headers["Content-Type"] = "application/json"
        return json.dumps(args["json"], ensure_ascii=False).encode("utf-8")
    body = args.get("body")
    return body.encode("utf-8") if body else None


def _summarize_set_cookies(headers: Any) -> list[dict[str, Any]]:
    """Return cookie attribute flags only — zero secret values."""
    out: list[dict[str, Any]] = []
    for k, v in headers.multi_items():
        if k.lower() != "set-cookie":
            continue
        segs = [s.strip() for s in v.split(";") if s.strip()]
        if not segs:
            continue
        name = segs[0].partition("=")[0].strip()[:64]
        flags = {s.lower().partition("=")[0].strip(): (s.partition("=")[2].strip() or True) for s in segs[1:]}
        out.append({
            "name": name,
            "httponly": "httponly" in flags,
            "secure": "secure" in flags,
            "samesite": str(flags.get("samesite", ""))[:16],
        })
    return out[:15]


def _sanitize_request_headers(host: str, raw_headers: Any, *, pin_host: bool = True) -> dict[str, str]:
    headers: dict[str, str] = {"Host": host} if pin_host else {}
    if not raw_headers:
        return headers
    if not isinstance(raw_headers, dict):
        raise ValueError("headers must be an object")
    for k, v in raw_headers.items():
        key, val = str(k).strip(), str(v)
        if not key or not _HEADER_KEY_RX.match(key) or "\r" in val or "\n" in val:
            raise ValueError(f"invalid header entry: '{key[:40]}'")
        if key.lower() in _REPLAY_SKIP_HEADERS:
            raise ValueError(f"header '{key}' cannot be overridden")
        headers[key] = val
    return headers


def _scrub_headers(red: Redactor, headers: Any, *, origin: str = "") -> dict[str, str]:
    """Scrub each header line individually so repeated Set-Cookie headers never hide secrets."""
    out: dict[str, list[str]] = {}
    for k, v in headers.multi_items():
        _, _, value = red.scrub(f"{k}: {v}", origin=origin).partition(": ")
        out.setdefault(k.lower(), []).append(value)
    return {k: ", ".join(vs) for k, vs in out.items()}


def _safe_origin(url: str, host: str) -> str:
    try:
        return canonical_origin(url, host)
    except ValueError:
        return ""


def _http_request_full(core: Core, origin: Origin, args: dict, ips: list[str]) -> tuple[Outcome, dict[str, str]]:
    """Route HTTP through ProxyGate when configured (no pinned Host so redirects stay safe);
    else connect directly to the verified IP with redirects off and record bodies via record_flow."""
    if not ips:
        raise RuntimeError("no in-scope target")
    use_proxy = bool(core.settings.proxy_url and origin.tool_run_id)
    url, host = _resolve_http_url(args, ips, use_proxy=use_proxy)
    method = str(args.get("method", "GET")).upper()
    if method not in _ALLOWED_HTTP_VERBS:
        raise ValueError(f"HTTP verb '{method}' is not allowed")
    headers = _sanitize_request_headers(host, args.get("headers"), pin_host=not use_proxy)
    raw_body = _encode_http_body(args, headers)
    client_kw: dict[str, Any] = {"verify": False}
    if use_proxy:
        client_kw["proxy"] = proxy_svc.proxy_url_for(
            core.settings.proxy_url, core.settings.signing_secret(), origin.tool_run_id or "",
        )
        client_kw["follow_redirects"] = bool(args.get("follow_redirects", True))
    else:
        client_kw["follow_redirects"] = False
    started = core.clock()
    with get_governor(core).client(**client_kw) as client:
        reply = client.request(method, url, headers=headers, content=raw_body)
    duration_ms = max(0, int((core.clock() - started) * 1000))
    vault = _load_vault(core, origin.session_id)
    before_ver = vault.version
    red = Redactor(vault)
    req_origin = _safe_origin(url, host)
    resp_headers = _scrub_headers(red, reply.headers, origin=req_origin)
    body = red.scrub(reply.text, origin=req_origin)
    size = len(reply.content)
    body_sha = hashlib.sha256(reply.content).hexdigest()[:16]
    cookies_set = _summarize_set_cookies(reply.headers)
    if not use_proxy:
        ctx = proxy_svc.ProxyRunContext(
            run_id=origin.tool_run_id or "", kind="tool_run", lab_id=origin.lab_id,
            owner_id=origin.owner_id, session_id=origin.session_id, tool_run_id=origin.tool_run_id,
            scope=Scope([], []), hosts={},
        )
        proxy_svc.record_flow(
            core, ctx, method=method, url=url, host=host, ip=ips[0], status=reply.status_code,
            req_headers=headers.items(), resp_headers=reply.headers.multi_items(),
            req_body=raw_body or b"", resp_body=reply.content or b"",
            duration_ms=duration_ms, verdict="allowed", vault=vault, origin=req_origin,
        )
        _save_session_vault_if_changed(core, origin.session_id, vault, before_ver)
    summary: dict[str, Any] = {
        "status": reply.status_code,
        "bytes": size,
        "duration_ms": duration_ms,
        "content_type": resp_headers.get("content-type", ""),
        "body_sha256": body_sha,
        "location": resp_headers.get("location", ""),
        "headers": dict(list(resp_headers.items())[:25]),
        "cookies_set": cookies_set,
        "body_head": body[:1200],
    }
    extra_artifacts: list[str] = []
    if len(body) > 1200 and "\x00" not in body[:512]:
        body_ref = core.files.put(body[:2_000_000].encode("utf-8", errors="replace"))
        summary["body_ref"] = body_ref
        extra_artifacts.append(body_ref)
    return Outcome(summary, result_ref=f"http:{reply.status_code}", extra_artifacts=extra_artifacts), resp_headers


def _http_request(core: Core, origin: Origin, args: dict, ips: list[str]) -> Outcome:
    outcome, _ = _http_request_full(core, origin, args, ips)
    return outcome


def _http_replay(core: Core, origin: Origin, args: dict, ips: list[str]) -> Outcome:
    """Resend one of the owner's recorded flows unchanged (Klass.TOUCH; mutations require intrusive approval, G86)."""
    if any(args.get(k) not in (None, "", {}) for k in _REPLAY_MUTATION_KEYS):
        raise RuntimeError("mutating a replayed request requires intrusive approval")
    original = tool_runs.flow(core, _owner(core, origin), origin.session_id or "", args.get("flow_id"))
    if original.verdict != "allowed":
        raise RuntimeError("cannot replay a denied flow")
    if original.ip and original.ip not in ips:
        raise RuntimeError("flow target is outside current task targets")
    parts = urlsplit(original.url)
    path = parts.path or "/"
    if parts.query:
        path = f"{path}?{parts.query}"
    req_headers = {k: str(v) for k, v in (original.req_headers or {}).items() if k.lower() not in _REPLAY_SKIP_HEADERS}
    body_bytes = core.files.read(original.req_body_ref) if original.req_body_ref else None
    outcome = _http_request(core, origin, {
        "targets": [original.host],
        "method": original.method,
        "tls": parts.scheme == "https",
        "port": parts.port or (443 if parts.scheme == "https" else 80),
        "path": path,
        "headers": req_headers,
        "body_bytes": body_bytes,
    }, ips)
    summary = {**outcome.summary, "replayed_flow": original.id, "prev_status": original.status,
               "status_changed": outcome.summary.get("status") != original.status}
    return Outcome(summary, result_ref=f"replay:{original.id}:{outcome.summary.get('status')}",
                   extra_artifacts=outcome.extra_artifacts)


def _read_body_preview(core: Core, ref: str, red: Redactor) -> tuple[str, int]:
    if not ref:
        return "", 0
    try:
        raw = core.files.read(ref)
        return red.scrub(raw.decode("utf-8", errors="replace")), len(raw)
    except Exception:
        return "", 0


def _diff_headers(before: dict[str, str], after: dict[str, str]) -> tuple[list[str], list[str], dict[str, dict[str, str]]]:
    b = {str(k).lower(): str(v) for k, v in (before or {}).items()}
    a = {str(k).lower(): str(v) for k, v in (after or {}).items()}
    added = sorted(k for k in a if k not in b)
    removed = sorted(k for k in b if k not in a)
    changed = {k: {"before": b[k][:120], "after": a[k][:120]} for k in sorted(a) if k in b and a[k] != b[k]}
    return added, removed, changed


def _validate_mutated_path(path: str) -> str:
    if (not path.startswith("/") or path.startswith("//") or "\\" in path
            or "://" in path or any(ord(c) < 32 for c in path)):
        raise ValueError("mutated path must be a relative path starting with a single '/'")
    return path


def _apply_header_mutations(base_headers: dict[str, str], args: dict) -> dict[str, str]:
    remove = {str(h).strip().lower() for h in (args.get("remove_headers") or [])}
    out = {
        k: str(v) for k, v in (base_headers or {}).items()
        if k.lower() not in _REPLAY_SKIP_HEADERS and k.lower() not in remove
    }
    for k, v in (args.get("set_headers") or {}).items():
        key, val = str(k).strip(), str(v)
        if (not key or not _HEADER_KEY_RX.match(key) or key.lower() in _REPLAY_SKIP_HEADERS
                or "\r" in val or "\n" in val):
            raise ValueError(f"invalid header mutation: '{key[:40]}'")
        for existing in [ek for ek in out if ek.lower() == key.lower()]:
            del out[existing]
        out[key] = val
    return out


def _http_replay_mutate(core: Core, origin: Origin, args: dict, ips: list[str]) -> Outcome:
    """Replay a recorded flow with controlled mutations strictly on the baseline host (Klass.INTRUSIVE)."""
    original = tool_runs.flow(core, _owner(core, origin), origin.session_id or "", args.get("flow_id"))
    if original.verdict != "allowed":
        raise RuntimeError("cannot replay a denied flow")
    if original.ip and original.ip not in ips:
        raise RuntimeError("flow target is outside current task targets")
    parts = urlsplit(original.url)
    base_path = parts.path or "/"
    if parts.query:
        base_path = f"{base_path}?{parts.query}"
    path = _validate_mutated_path(str(args["path"])) if args.get("path") is not None else base_path
    method = str(args.get("method") or original.method).upper()
    if method not in _ALLOWED_HTTP_VERBS:
        raise ValueError(f"HTTP verb '{method}' is not allowed")
    req_headers = _apply_header_mutations(original.req_headers or {}, args)
    if args.get("body") is not None:
        body_bytes: bytes | None = str(args["body"]).encode("utf-8")
    elif original.req_body_ref:
        body_bytes = core.files.read(original.req_body_ref)
    else:
        body_bytes = None
    outcome, full_resp_headers = _http_request_full(core, origin, {
        "targets": [original.host],
        "method": method,
        "tls": parts.scheme == "https",
        "port": parts.port or (443 if parts.scheme == "https" else 80),
        "path": path,
        "headers": req_headers,
        "body_bytes": body_bytes,
    }, ips)
    red = Redactor(_load_vault(core, origin.session_id))
    base_body, base_size = _read_body_preview(core, original.resp_body_ref, red)
    after_body = str(outcome.summary.get("body_head") or "")
    added, removed, changed = _diff_headers(original.resp_headers or {}, full_resp_headers)
    diff_lines = list(difflib.unified_diff(
        base_body[:1200].splitlines(), after_body.splitlines(),
        fromfile="baseline", tofile="mutated", lineterm="", n=1,
    ))
    diff = {
        "status_before": original.status,
        "status_after": outcome.summary.get("status"),
        "status_changed": outcome.summary.get("status") != original.status,
        "size_before": base_size,
        "size_after": outcome.summary.get("bytes", 0),
        "size_delta": int(outcome.summary.get("bytes", 0)) - base_size,
        "headers_added": added[:15],
        "headers_removed": removed[:15],
        "headers_changed": dict(list(changed.items())[:15]),
        "body_diff_preview": "\n".join(diff_lines)[:1000],
    }
    return Outcome({**outcome.summary, "replayed_flow": original.id, "diff": diff},
                   result_ref=f"replay_mutate:{original.id}:{outcome.summary.get('status')}",
                   extra_artifacts=outcome.extra_artifacts)
