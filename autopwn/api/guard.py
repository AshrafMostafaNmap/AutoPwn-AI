"""What applies to every request before a route sees it: a limit on the body, and headers on the answer."""
from __future__ import annotations

import re

from starlette.types import ASGIApp, Message, Receive, Scope, Send

from .errors import problem

MAX_BODY = 2 * 1024 * 1024
MAX_ATTACHMENT_BODY = 6 * 1024 * 1024
_ATTACHMENT_PATH = re.compile(r"^/api/agent/sessions/[^/]+/attachments$")
HEADERS = [(b"x-content-type-options", b"nosniff"), (b"x-frame-options", b"DENY"), (b"referrer-policy", b"no-referrer"),
           (b"strict-transport-security", b"max-age=31536000"),
           (b"content-security-policy", b"default-src 'self'; object-src 'none'; img-src 'self' data: blob:; font-src 'self' data:; "
                                        b"style-src 'self' 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; "
                                        b"base-uri 'none'; form-action 'self'")]


def _max_body_for(scope: Scope) -> int:
    if scope.get("method") == "POST" and _ATTACHMENT_PATH.match(scope.get("path", "")):
        return MAX_ATTACHMENT_BODY
    return MAX_BODY


class TooLarge(Exception):
    pass


class Guard:
    def __init__(self, app: ASGIApp):
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        limit = _max_body_for(scope)
        length = dict(scope["headers"]).get(b"content-length", b"0")
        read, too_large = 0, length.isdigit() and int(length) > limit

        async def limited() -> Message:
            nonlocal read, too_large
            message = await receive()
            read += len(message.get("body", b""))
            if read > limit:
                too_large = True
                raise TooLarge
            return message

        async def marked(message: Message) -> None:
            if message["type"] == "http.response.start":
                existing = list(message.get("headers", []))
                present = {k.lower() for k, _ in existing}
                for k, v in HEADERS:
                    if k not in present:
                        existing.append((k, v))
                        present.add(k)
                if scope["path"].startswith("/api/") and b"cache-control" not in present:
                    existing.append((b"cache-control", b"no-store"))
                message["headers"] = existing
            await send(message)

        async def unless_too_large(message: Message) -> None:
            if not too_large:                   # else the application's own answer to the cut body is dropped
                await marked(message)
        if not too_large:
            try:
                await self.app(scope, limited, unless_too_large)
            except TooLarge:
                pass
        if too_large:
            await problem(413, "too_large", f"a request has at most {limit // 1024} KB")(scope, receive, marked)
