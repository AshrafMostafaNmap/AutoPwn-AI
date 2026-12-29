from __future__ import annotations

from fastapi import APIRouter

from ...services import accounts, auth, permissions, sessions, tokens
from ..deps import CoreDep, User
from ..schemas import (
    Account,
    CreatedToken,
    MyPermissionsOut,
    NewToken,
    PasswordChange,
    ProfileChange,
    SignIn,
    Token,
)

router = APIRouter(prefix="/me", tags=["me"])


@router.get("")
def get_me(core: CoreDep, user: User) -> Account:
    return Account.model_validate(accounts.get(core, user, user.id))


@router.get("/permissions")
def get_my_permissions(core: CoreDep, user: User, lab_id: str | None = None) -> MyPermissionsOut:
    return MyPermissionsOut.model_validate(permissions.my_permissions(core, user, lab_id=lab_id))


@router.patch("")
def update_me(body: ProfileChange, core: CoreDep, user: User) -> Account:
    return Account.model_validate(accounts.update_profile(core, user, user.id, **body.model_dump(exclude_unset=True)))


@router.post("/password", status_code=204)
def change_my_password(body: PasswordChange, core: CoreDep, user: User) -> None:
    auth.change_password(core, user, body.current, body.new)


@router.get("/sessions")
def list_my_sessions(core: CoreDep, user: User) -> list[SignIn]:
    return [SignIn.model_validate(row).model_copy(update={"current": row.id == user.session_id}) for row in sessions.listing(core, user)]


@router.delete("/sessions/{session_id}", status_code=204)
def end_my_session(session_id: str, core: CoreDep, user: User) -> None:
    sessions.end(core, user, session_id)


@router.get("/tokens")
def list_my_tokens(core: CoreDep, user: User) -> list[Token]:
    return [Token.model_validate(row) for row in tokens.listing(core, user)]


@router.post("/tokens", status_code=201)
def create_my_token(body: NewToken, core: CoreDep, user: User) -> CreatedToken:
    made = tokens.create(core, user, body.name)
    return CreatedToken(**Token.model_validate(made.row).model_dump(), value=made.value)


@router.delete("/tokens/{token_id}", status_code=204)
def revoke_my_token(token_id: str, core: CoreDep, user: User) -> None:
    tokens.revoke(core, user, token_id)
