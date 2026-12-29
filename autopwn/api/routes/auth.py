from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Cookie, Request, Response

from ...services import auth
from ...services.errors import NotSignedIn
from ..deps import CoreDep, User, address
from ..schemas import Login, Me, Session

router = APIRouter(prefix="/auth", tags=["auth"])
COOKIE = "autopwn_refresh"
Refresh = Annotated[str | None, Cookie(alias=COOKIE, include_in_schema=False)]


def _session(response: Response, tokens: auth.Tokens, max_age: int, *, secure: bool = True) -> Session:
    """The refresh token is a cookie that scripts cannot read and other sites cannot send."""
    response.set_cookie(COOKIE, tokens.refresh, max_age=max_age, path="/api/auth", secure=secure, httponly=True, samesite="strict")
    return Session(access_token=tokens.access, expires_in=tokens.expires_in, user=Me.model_validate(tokens.user))


@router.post("/login")
def login(body: Login, request: Request, response: Response, core: CoreDep) -> Session:
    tokens = auth.login(core, body.username, body.password, ip=address(request), user_agent=request.headers.get("user-agent", ""))
    return _session(response, tokens, core.settings.refresh_ttl, secure=core.settings.cookie_secure)


@router.post("/refresh")
def refresh(request: Request, response: Response, core: CoreDep, cookie: Refresh = None) -> Session:
    if not cookie:
        raise NotSignedIn("sign in first")
    return _session(response, auth.refresh(core, cookie, ip=address(request)), core.settings.refresh_ttl, secure=core.settings.cookie_secure)


@router.post("/logout", status_code=204)
def logout(response: Response, core: CoreDep, user: User) -> None:
    auth.logout(core, user)
    response.delete_cookie(COOKIE, path="/api/auth", secure=core.settings.cookie_secure, httponly=True, samesite="strict")
