"""Every error is {"code", "message"}: the code is stable, the message is for people. No stack traces."""
from __future__ import annotations

import logging

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException

from ..services.errors import BadCursor, Conflict, Forbidden, Invalid, NotFound, NotSignedIn, ServiceError, TooMany

log = logging.getLogger(__name__)
STATUS = {Invalid: 400, NotSignedIn: 401, Forbidden: 403, NotFound: 404, Conflict: 409, TooMany: 429}
CODES = {404: "not_found", 405: "method_not_allowed"}


def problem(status: int, code: str, message: str, headers: dict[str, str] | None = None) -> JSONResponse:
    return JSONResponse({"code": code, "message": message}, status, headers)


def install(app: FastAPI) -> None:
    @app.exception_handler(ServiceError)
    async def refused(_: Request, e: ServiceError) -> JSONResponse:
        status = next((code for kind, code in STATUS.items() if isinstance(e, kind)), 400)
        wait = getattr(e, "retry_after", None)
        return problem(status, e.code, str(e), {"Retry-After": str(wait)} if wait else None)

    @app.exception_handler(BadCursor)
    async def lost(_: Request, e: BadCursor) -> JSONResponse:
        return problem(400, "invalid_cursor", str(e))

    @app.exception_handler(RequestValidationError)
    async def malformed(_: Request, e: RequestValidationError) -> JSONResponse:
        first = e.errors()[0]
        where = ".".join(str(part) for part in first["loc"][1:])
        return problem(422, "invalid", f"{where}: {first['msg']}" if where else first["msg"])

    @app.exception_handler(HTTPException)
    async def http(_: Request, e: HTTPException) -> JSONResponse:
        return problem(e.status_code, CODES.get(e.status_code, "error"), str(e.detail))

    @app.exception_handler(Exception)
    async def unexpected(request: Request, e: Exception) -> JSONResponse:
        log.exception("%s %s failed", request.method, request.url.path, exc_info=e)
        return problem(500, "internal", "something went wrong on the server")
