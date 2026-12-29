"""Live events over a WebSocket.

A browser cannot set headers on a WebSocket, so the first message is the access token. The
connection outlives that token: every few seconds it is checked that the user is still signed in
and still in the lab, so signing out closes it.
"""
from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator
from typing import Annotated

from fastapi import APIRouter, Query, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import StreamingResponse
from starlette.concurrency import run_in_threadpool

from ...domain.vault import canonical_origin
from ...services import auth, events, sessions
from ...services.core import Actor, Core
from ...services.errors import ServiceError
from ..deps import CoreDep, User

router = APIRouter()
CHECK_EVERY = 5.0
PING_EVERY = 25.0
HELLO_WITHIN = 10.0
STREAM_POLL_MAX = 2.0
NOT_SIGNED_IN, NOT_ALLOWED_ORIGIN, NOT_ALLOWED = 4401, 4403, 4404


def _sse_frame(payload: dict) -> str:
    return f"data: {json.dumps(payload)}\n\n"


async def _sse_replay(core: Core, audience: events.Audience, since: int | None) -> tuple[list[str], int]:
    sent = since or 0
    if since is None:
        return [], sent
    missed_items, truncated = await run_in_threadpool(events.missed_since, core, audience, since)
    frames: list[str] = []
    for message in missed_items:
        frames.append(_sse_frame(message))
        sent = max(sent, int(message["id"]))
    if truncated:
        frames.append(_sse_frame({"kind": "resync"}))
    return frames, sent


async def _sse_stream(
    request: Request,
    core: Core,
    actor: Actor,
    audience: events.Audience,
    since: int | None,
) -> AsyncIterator[str]:
    async with request.app.state.hub.listen() as queue:
        replay, sent = await _sse_replay(core, audience, since)
        for frame in replay:
            yield frame
        yield _sse_frame({"kind": "ready"})
        loop = asyncio.get_running_loop()
        now = loop.time()
        check_at = now + CHECK_EVERY
        ping_at = now + PING_EVERY
        while not await request.is_disconnected():
            wait_for = min(STREAM_POLL_MAX, max(0.1, min(check_at, ping_at) - loop.time()))
            try:
                message = await asyncio.wait_for(queue.get(), wait_for)
            except TimeoutError:
                message = None
            if message is not None:
                if message["kind"] == "resync":
                    yield _sse_frame(message)
                elif int(message["id"]) > sent and audience.hears(message):
                    yield _sse_frame(message)
                    sent = int(message["id"])
            now = loop.time()
            if now >= check_at:
                if not await run_in_threadpool(_still_allowed, core, actor, audience.lab_id):
                    return
                check_at = now + CHECK_EVERY
            if now >= ping_at:
                yield _sse_frame({"kind": "ping"})
                ping_at = now + PING_EVERY


@router.get("/events/stream")
async def live_events_stream(
    request: Request,
    core: CoreDep,
    user: User,
    lab_id: Annotated[str, Query(max_length=32)],
    since: int | None = None,
) -> StreamingResponse:
    """Authenticated HTTPS SSE fallback for browsers/webviews where `wss://` upgrade is blocked."""
    audience = await run_in_threadpool(events.audience, core, user, lab_id)
    return StreamingResponse(
        _sse_stream(request, core, user, audience, since),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache, no-store", "X-Accel-Buffering": "no"},
    )


def _origin_allowed(socket: WebSocket) -> bool:
    """CSWSH guard: allow absent Origin (non-browser clients); any present Origin must exactly match
    the dashboard's canonical same-origin (Host + ws/wss or X-Forwarded-Proto scheme)."""
    if "origin" not in socket.headers:
        return True
    raw_origin = socket.headers.get("origin", "").strip()
    if not raw_origin or raw_origin.lower() == "null":
        return False
    host = socket.headers.get("host", "").strip()
    if not host:
        return False
    fwd_proto = socket.headers.get("x-forwarded-proto", "").split(",")[0].strip().lower()
    scheme = "https" if (socket.url.scheme.lower() == "wss" or fwd_proto == "https") else "http"
    try:
        provided = canonical_origin(raw_origin)
        expected = canonical_origin(f"{scheme}://{host}")
    except ValueError:
        return False
    return provided == expected and provided.startswith(("http://", "https://"))


@router.websocket("/events")
async def live_events(socket: WebSocket, lab_id: Annotated[str, Query(max_length=32)], since: int | None = None) -> None:
    """`since`: the id of the last event the page has, to get what it missed."""
    core: Core = socket.app.state.core
    if not _origin_allowed(socket):
        await socket.close(NOT_ALLOWED_ORIGIN)
        return
    await socket.accept()
    try:
        token = await asyncio.wait_for(socket.receive_text(), HELLO_WITHIN)
        actor = await run_in_threadpool(auth.verify, core, token[:4096], ip=socket.client.host if socket.client else "")
        if actor.must_change:
            raise ServiceError("change your password first")
    except (TimeoutError, ServiceError):
        await socket.close(NOT_SIGNED_IN)
        return
    except WebSocketDisconnect:
        return
    try:
        audience = await run_in_threadpool(events.audience, core, actor, lab_id)
    except ServiceError:
        await socket.close(NOT_ALLOWED)
        return
    async with socket.app.state.hub.listen() as queue:          # listening before the catch-up, so nothing falls between
        sent = since or 0
        if since is not None:
            missed_items, truncated = await run_in_threadpool(events.missed_since, core, audience, since)
            for message in missed_items:
                await socket.send_text(json.dumps(message))
                sent = max(sent, int(message["id"]))
            if truncated:
                await socket.send_text(json.dumps({"kind": "resync"}))
        await socket.send_text(json.dumps({"kind": "ready"}))
        reader = asyncio.create_task(_reader(socket))
        relay = asyncio.create_task(_relay(socket, core, actor, audience, queue, sent))
        pending: set[asyncio.Task[None]] = {reader, relay}
        try:
            _done, pending = await asyncio.wait(pending, return_when=asyncio.FIRST_COMPLETED)
        finally:
            for task in pending:
                task.cancel()
            if pending:
                await asyncio.gather(*pending, return_exceptions=True)


async def _reader(socket: WebSocket) -> None:
    """Drain client keepalive replies (`pong`) until the peer disconnects."""
    try:
        while True:
            text = (await socket.receive_text()).strip()
            if text in ("pong", '{"kind":"pong"}', '{"kind": "pong"}'):
                continue
    except (WebSocketDisconnect, RuntimeError):
        return


async def _relay(socket: WebSocket, core: Core, actor: Actor, audience: events.Audience, queue: asyncio.Queue, sent: int) -> None:
    loop = asyncio.get_running_loop()
    now = loop.time()
    check_at = now + CHECK_EVERY
    ping_at = now + PING_EVERY
    try:
        while True:
            wait_for = max(0.0, min(check_at, ping_at) - loop.time())
            try:
                message = await asyncio.wait_for(queue.get(), wait_for)
            except TimeoutError:
                message = None
            if message is not None:
                if message["kind"] == "resync":
                    await socket.send_text(json.dumps(message))
                elif int(message["id"]) > sent and audience.hears(message):
                    await socket.send_text(json.dumps(message))
                    sent = int(message["id"])
            now = loop.time()
            if now >= check_at:
                if not await run_in_threadpool(_still_allowed, core, actor, audience.lab_id):
                    await socket.close(NOT_SIGNED_IN)
                    return
                check_at = now + CHECK_EVERY
            if now >= ping_at:
                await socket.send_text(json.dumps({"kind": "ping"}))
                ping_at = now + PING_EVERY
    except (WebSocketDisconnect, RuntimeError):
        return


def _still_allowed(core: Core, actor: Actor, lab_id: str) -> bool:
    try:
        events.audience(core, actor, lab_id)
    except ServiceError:
        return False
    return sessions.alive(core, actor)
