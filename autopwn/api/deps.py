"""What routes ask for: the services' core and the user making the request."""
from __future__ import annotations

from typing import Annotated

from fastapi import Depends, Query, Request
from fastapi.security import HTTPBearer
from fastapi.security.http import HTTPAuthorizationCredentials

from ..services import auth
from ..services.core import Actor, Core
from ..services.errors import Forbidden, NotSignedIn

_bearer = HTTPBearer(auto_error=False, description="The access token from POST /api/auth/login")
# What a user with a temporary password may still do.
BEFORE_CHANGE = frozenset({"/api/me", "/api/me/password", "/api/auth/logout"})


def core_of(request: Request) -> Core:
    return request.app.state.core


def address(request: Request) -> str:
    return request.client.host if request.client else ""


CoreDep = Annotated[Core, Depends(core_of)]


def signed_in(request: Request, core: CoreDep, credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer)]) -> Actor:
    if credentials is None:
        raise NotSignedIn("sign in first")
    actor = auth.verify(core, credentials.credentials, ip=address(request))
    if actor.must_change and request.url.path not in BEFORE_CHANGE:
        raise Forbidden("change your temporary password first", "password_change_required")
    return actor


User = Annotated[Actor, Depends(signed_in)]
Limit = Annotated[int, Query(ge=1, le=200)]
Cursor = Annotated[str | None, Query(max_length=300, description="`next` from the page before")]
