"""Proxy attribution, HMAC credentials, and content-addressed HTTP flow storage (T11.1, 04 §6).

Every HTTP request entering the proxy authenticates with Basic(run_id, HMAC-SHA256(secret, run_id)).
Nothing secret is stored per run: the proxy derives and verifies the MAC from Settings.signing_secret(),
resolves the run (ToolRun or ScanRow) to its owner's effective scope (lab scope ∩ student slice), and
records scrubbed headers plus size-capped content-addressed bodies into HttpFlow.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import io
import re
import time
import zlib
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from sqlalchemy import select

from ..db.tables import AgentSession, HttpFlow, ScanRow, ToolRun, User
from ..domain.redaction import Redactor
from ..domain.roe import TimeWindow
from ..domain.scope import Scope
from ..domain.serde import from_dict
from ..domain.vault import Vault
from .access import access_to
from .core import Actor, Core
from .errors import Forbidden, NotFound
from .toolcatalog import get as tool_spec

MAX_BODY_BYTES = 1_048_576                              # 1 MiB cap per stored request/response body (M6)
_DECOMP_CHUNK_BYTES = 16_384
_MAX_ENCODINGS = 3
_SURROGATE_RX = re.compile(r"([\udc80-\udcff]+)")
_DROP_HEADERS = frozenset({"proxy-authorization", "proxy-connection"})
_ACTIVE_STATUSES = frozenset({"queued", "running"})
_ACTIVE_SESSION_STATUSES = frozenset({"running", "waiting_user", "awaiting_approval"})
SESSION_RUN_PREFIX = "session."


@dataclass(frozen=True)
class ProxyRunContext:
    run_id: str
    kind: str                                           # "tool_run" | "scan"
    lab_id: str
    owner_id: str
    session_id: str | None
    tool_run_id: str | None
    scope: Scope
    hosts: dict[str, str]


def credentials(secret: str, run_id: str) -> tuple[str, str]:
    """Derive deterministic (username, password) for Proxy-Authorization from server secret + run_id."""
    if not secret or not run_id:
        raise ValueError("secret and run_id are required")
    mac = hmac.new(secret.encode("utf-8"), run_id.encode("utf-8"), hashlib.sha256).hexdigest()
    return run_id, mac


def proxy_url_for(base_url: str, secret: str, run_id: str) -> str:
    """Embed HMAC proxy credentials into a proxy base URL (e.g. http://proxy:8080)."""
    parts = urlsplit(base_url)
    user, mac = credentials(secret, run_id)
    host = parts.hostname or ""
    host = f"[{host}]" if ":" in host else host
    netloc = f"{user}:{mac}@{host}" + (f":{parts.port}" if parts.port else "")
    return urlunsplit(parts._replace(netloc=netloc))


def authenticate(secret: str, header: str) -> str | None:
    """Verify a Proxy-Authorization Basic header in constant time. Returns run_id or None."""
    if not secret or not header:
        return None
    scheme, _, encoded = header.strip().partition(" ")
    if scheme.lower() != "basic" or not encoded:
        return None
    try:
        decoded = base64.b64decode(encoded.strip(), validate=True).decode("utf-8")
    except (binascii.Error, UnicodeDecodeError, ValueError):
        return None
    run_id, sep, provided = decoded.partition(":")
    if not sep or not run_id or not provided:
        return None
    _, expected = credentials(secret, run_id)
    return run_id if hmac.compare_digest(provided, expected) else None


def lookup_run(core: Core, run_id: str) -> ProxyRunContext | None:
    """Resolve an active ToolRun, session:<sid> active browser ToolRun, or ScanRow into its scope context."""
    if not run_id:
        return None
    with core.db.session() as s:
        if run_id.startswith(SESSION_RUN_PREFIX):
            sid = run_id.removeprefix(SESSION_RUN_PREFIX)
            if not sid:
                return None
            stmt = (
                select(ToolRun)
                .where(ToolRun.session_id == sid, ToolRun.queue == "browser", ToolRun.status == "running")
                .order_by(ToolRun.started_at.desc(), ToolRun.created_at.desc())
                .limit(1)
            )
            tool_run = s.scalars(stmt).first()
            if tool_run is None:
                return None
            return _build_context(s, run_id, "tool_run", tool_run.lab_id, tool_run.owner_id,
                                  tool_run.session_id, tool_run.id, tool_name=tool_run.tool, now=core.clock())
        tool_run = s.get(ToolRun, run_id)
        if tool_run is not None:
            if tool_run.status not in _ACTIVE_STATUSES:
                return None
            return _build_context(s, run_id, "tool_run", tool_run.lab_id, tool_run.owner_id,
                                  tool_run.session_id, tool_run.id, tool_name=tool_run.tool, now=core.clock())
        scan = s.get(ScanRow, run_id)
        if scan is not None:
            if scan.status not in _ACTIVE_STATUSES:
                return None
            return _build_context(s, run_id, "scan", scan.lab_id, scan.requested_by, None, None, now=core.clock())
    return None


def session_active(core: Core, run_id: str) -> bool:
    """Return True when a `session.<id>` run key still points to an active AgentSession."""
    if not run_id.startswith(SESSION_RUN_PREFIX):
        return False
    sid = run_id.removeprefix(SESSION_RUN_PREFIX)
    if not sid:
        return False
    with core.db.session() as s:
        status = s.scalar(select(AgentSession.status).where(AgentSession.id == sid))
    return status in _ACTIVE_SESSION_STATUSES


def _build_context(s, run_id: str, kind: str, lab_id: str, owner_id: str,
                   session_id: str | None, tool_run_id: str | None,
                   *, tool_name: str = "", now: float | None = None) -> ProxyRunContext | None:
    user = s.get(User, owner_id)
    if user is None or not user.active:
        return None
    actor = Actor(user.id, user.username, user.role, kind="agent")
    try:
        access = access_to(s, actor, lab_id)
    except (NotFound, Forbidden):
        return None
    if access.lab.locked or not access.lab.authorization:
        return None
    check_now = time.time() if now is None else now
    if access.lab.window and not from_dict(TimeWindow, access.lab.window).contains(check_now):
        return None
    from . import permissions

    eff = permissions.effective_permissions(s, actor, access.lab, now=check_now)
    if not eff.active:
        return None
    required_action = "scans.start" if kind == "scan" else "agent.chat"
    if not eff.allows(required_action):
        return None
    if kind == "tool_run" and tool_name:
        spec = tool_spec(tool_name)
        if spec is not None and spec.capability and not eff.allows(spec.capability):
            return None
    return ProxyRunContext(
        run_id=run_id, kind=kind, lab_id=lab_id, owner_id=owner_id,
        session_id=session_id, tool_run_id=tool_run_id,
        scope=access.scope, hosts=dict(access.lab.hosts or {}),
    )


def _header_value(headers: Iterable[tuple[str, str]], name: str) -> str:
    low = name.lower()
    return ", ".join(v for k, v in headers if k.lower() == low)


def _decompress_zlib(data: bytes, wbits: int, max_bytes: int) -> tuple[bytes, bool]:
    dec = zlib.decompressobj(wbits)
    out = bytearray()
    truncated = False
    pos = 0
    limit = min(len(data), max_bytes * 4)
    while pos < limit and not truncated:
        pending = data[pos : pos + _DECOMP_CHUNK_BYTES]
        pos += len(pending)
        while pending:
            rem = max_bytes + 1 - len(out)
            if rem <= 0:
                truncated = True
                break
            out.extend(dec.decompress(pending, rem))
            if len(out) > max_bytes:
                truncated = True
                break
            pending = dec.unconsumed_tail
    if len(data) > limit and not truncated:
        truncated = True
    if not truncated:
        out.extend(dec.flush())
        if len(out) > max_bytes:
            truncated = True
        elif not dec.eof:
            raise zlib.error("incomplete compressed stream")
    return bytes(out[:max_bytes]), truncated


def _decompress_brotli(data: bytes, max_bytes: int) -> tuple[bytes, bool]:
    try:
        import brotli
    except ImportError:
        raise LookupError("brotli unavailable") from None
    dec = brotli.Decompressor()
    out = bytearray()
    truncated = False
    pos = 0
    limit = min(len(data), max_bytes * 4)
    while pos < limit and not truncated:
        chunk = data[pos : pos + _DECOMP_CHUNK_BYTES]
        pos += len(chunk)
        rem = max_bytes + 1 - len(out)
        if rem <= 0:
            truncated = True
            break
        try:
            piece = dec.process(chunk, output_buffer_limit=rem)
        except TypeError:
            piece = dec.process(chunk)
        out.extend(piece)
        if len(out) > max_bytes or (hasattr(dec, "can_accept_more_data") and not dec.can_accept_more_data()):
            truncated = True
    if len(data) > limit and not truncated:
        truncated = True
    if not truncated and hasattr(dec, "is_finished") and not dec.is_finished():
        raise ValueError("incomplete brotli stream")
    return bytes(out[:max_bytes]), truncated


def _decompress_zstd(data: bytes, max_bytes: int) -> tuple[bytes, bool]:
    try:
        import zstandard
    except ImportError:
        zstandard = None  # type: ignore[assignment]
    if zstandard is not None:
        reader = zstandard.ZstdDecompressor().stream_reader(io.BytesIO(data), read_across_frames=True)
        raw = reader.read(max_bytes + 1)
        return raw[:max_bytes], len(raw) > max_bytes
    try:
        from compression import zstd as std_zstd  # type: ignore[import-not-found]
    except ImportError:
        raise LookupError("zstd unavailable") from None
    dec = std_zstd.ZstdDecompressor()
    out = bytearray()
    truncated = False
    pos = 0
    limit = min(len(data), max_bytes * 4)
    while pos < limit and not truncated:
        chunk = data[pos : pos + _DECOMP_CHUNK_BYTES]
        pos += len(chunk)
        rem = max_bytes + 1 - len(out)
        if rem <= 0:
            truncated = True
            break
        out.extend(dec.decompress(chunk, max_length=rem))
        if len(out) > max_bytes:
            truncated = True
    if len(data) > limit and not truncated:
        truncated = True
    return bytes(out[:max_bytes]), truncated


def _decode_one_encoding(data: bytes, coding: str, max_bytes: int) -> tuple[bytes, bool]:
    if coding in ("", "identity"):
        return data, False
    if coding in ("gzip", "x-gzip"):
        return _decompress_zlib(data, 16 + zlib.MAX_WBITS, max_bytes)
    if coding == "deflate":
        try:
            return _decompress_zlib(data, zlib.MAX_WBITS, max_bytes)
        except zlib.error:
            return _decompress_zlib(data, -zlib.MAX_WBITS, max_bytes)
    if coding == "br":
        return _decompress_brotli(data, max_bytes)
    if coding == "zstd":
        return _decompress_zstd(data, max_bytes)
    raise LookupError(f"unsupported encoding '{coding}'")


def decode_body(body: bytes, content_encoding: str, *, max_bytes: int = MAX_BODY_BYTES) -> tuple[bytes, bool, str]:
    """Safely decompress HTTP body (bounded to `max_bytes` to stop compression bombs).

    Returns `(decoded_bytes, truncated, error_reason)`. Never returns unredacted compressed bytes on failure.
    """
    if not body:
        return b"", False, ""
    codings = [tok.strip().lower() for tok in content_encoding.split(",") if tok.strip() and tok.strip().lower() != "identity"]
    if not codings:
        return body, len(body) > max_bytes, ""
    if len(codings) > _MAX_ENCODINGS:
        return b"[compressed body omitted: too many Content-Encoding layers]", False, "too_many_encodings"
    current = body
    truncated = False
    for coding in reversed(codings):
        try:
            current, hit_cap = _decode_one_encoding(current, coding, max_bytes)
            truncated = truncated or hit_cap
        except LookupError:
            return f"[compressed body omitted: unsupported Content-Encoding '{coding}']".encode("ascii", errors="ignore"), False, f"unsupported:{coding}"
        except Exception:
            return f"[compressed body omitted: failed to decode Content-Encoding '{coding}']".encode("ascii", errors="ignore"), False, f"decode_failed:{coding}"
        if truncated:
            break
    return current, truncated, ""


def scrub_headers(redactor: Redactor, headers: Iterable[tuple[str, str]], *, origin: str = "") -> dict[str, str]:
    """Scrub each header line individually so repeated Set-Cookie headers never hide secrets."""
    grouped: dict[str, list[str]] = {}
    for k, v in headers:
        lower = k.lower()
        if lower in _DROP_HEADERS:
            continue
        _, _, clean = redactor.scrub(f"{k}: {v}", origin=origin).partition(": ")
        grouped.setdefault(lower, []).append(clean)
    return {k: ", ".join(vs) for k, vs in grouped.items()}


def _store_body(
    core: Core,
    redactor: Redactor,
    body: bytes,
    *,
    origin: str = "",
    content_encoding: str = "",
) -> tuple[str, bool, str]:
    if not body:
        return "", False, ""
    decoded, truncated, err = decode_body(body, content_encoding, max_bytes=MAX_BODY_BYTES)
    capped = decoded[:MAX_BODY_BYTES]
    text = capped.decode("utf-8", errors="surrogateescape")
    parts = _SURROGATE_RX.split(text)
    if len(parts) == 1:
        scrubbed = redactor.scrub(text, origin=origin)
    else:
        # Leave invalid/binary byte runs intact (avoid U+FFFD corruption) while scrubbing every valid text span.
        scrubbed = "".join(
            part if idx % 2 else redactor.scrub(part, origin=origin)
            for idx, part in enumerate(parts)
        )
    cleaned = scrubbed.encode("utf-8", errors="surrogateescape")[:MAX_BODY_BYTES]
    return core.files.put(cleaned), truncated, err


def record_flow(
    core: Core,
    ctx: ProxyRunContext,
    *,
    method: str,
    url: str,
    host: str,
    ip: str,
    status: int | None,
    req_headers: Iterable[tuple[str, str]],
    resp_headers: Iterable[tuple[str, str]],
    req_body: bytes = b"",
    resp_body: bytes = b"",
    duration_ms: int | None = None,
    verdict: str = "allowed",
    reason: str = "",
    meta: dict[str, Any] | None = None,
    vault: Vault | None = None,
    origin: str = "",
) -> int:
    """Persist one proxied HTTP flow with scrubbed headers and bounded, decompressed, content-addressed bodies."""
    raw_req_hdrs = list(req_headers)
    raw_resp_hdrs = list(resp_headers)
    redactor = Redactor(vault if vault is not None else Vault())
    clean_req = scrub_headers(redactor, raw_req_hdrs, origin=origin)
    clean_resp = scrub_headers(redactor, raw_resp_hdrs, origin=origin)
    req_ref, req_trunc, req_err = _store_body(
        core, redactor, req_body, origin=origin, content_encoding=_header_value(raw_req_hdrs, "content-encoding"),
    )
    resp_ref, resp_trunc, resp_err = _store_body(
        core, redactor, resp_body, origin=origin, content_encoding=_header_value(raw_resp_hdrs, "content-encoding"),
    )
    flow_meta = dict(meta or {})
    if req_trunc:
        flow_meta["req_body_truncated"] = True
    if resp_trunc:
        flow_meta["resp_body_truncated"] = True
    if req_err:
        flow_meta["req_body_encoding_error"] = req_err
    if resp_err:
        flow_meta["resp_body_encoding_error"] = resp_err
    row = HttpFlow(
        lab_id=ctx.lab_id, owner_id=ctx.owner_id, session_id=ctx.session_id, tool_run_id=ctx.tool_run_id,
        ts=core.clock(), method=method.upper()[:16], url=redactor.scrub(url, origin=origin), host=host[:255], ip=ip[:64],
        status=status, req_headers=clean_req, resp_headers=clean_resp,
        req_body_ref=req_ref, resp_body_ref=resp_ref,
        content_type=clean_resp.get("content-type", ""), duration_ms=duration_ms,
        verdict=verdict, reason=reason, meta=flow_meta,
    )
    with core.db.session() as s:
        s.add(row)
        s.flush()
        return row.id
