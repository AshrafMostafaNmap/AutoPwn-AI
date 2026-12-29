"""Refusals. `code` is stable and meant for programs, the message for people."""
from __future__ import annotations

from ..db.paging import BadCursor

__all__ = ["BadCursor", "Conflict", "Forbidden", "Invalid", "NotFound", "NotSignedIn", "ServiceError", "TooMany"]


class ServiceError(Exception):
    code = "error"

    def __init__(self, message: str, code: str = ""):
        super().__init__(message)
        self.code = code or self.code


class Invalid(ServiceError):
    """What was asked for makes no sense."""
    code = "invalid"


class NotSignedIn(ServiceError):
    code = "not_signed_in"


class Forbidden(ServiceError):
    code = "forbidden"


class NotFound(ServiceError):
    """It does not exist, or it is someone else's: the caller cannot tell which."""
    code = "not_found"


class Conflict(ServiceError):
    code = "conflict"


class TooMany(ServiceError):
    code = "limit"

    def __init__(self, message: str, code: str = "", retry_after: int | None = None):
        super().__init__(message, code)
        self.retry_after = retry_after
