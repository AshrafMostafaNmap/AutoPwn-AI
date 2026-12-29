from __future__ import annotations

from fastapi import APIRouter

from ...services import accounts, permissions
from ...services.accounts import NewUser
from ..deps import CoreDep, Cursor, Limit, User
from ..schemas import (
    Account,
    AccountChange,
    ActiveChange,
    CreatedAccount,
    NewAccount,
    PageOut,
    PermissionOverrideIn,
    Role,
    RoleChange,
    Roster,
    RosterLine,
    UserPermissionsOut,
)

router = APIRouter(prefix="/users", tags=["users"])


@router.get("")
def list_users(core: CoreDep, user: User, role: Role | None = None, limit: Limit = 50, after: Cursor = None) -> PageOut[Account]:
    return PageOut[Account].model_validate(accounts.listing(core, user, role=role, limit=limit, after=after))


@router.post("", status_code=201)
def create_user(body: NewAccount, core: CoreDep, user: User) -> CreatedAccount:
    return CreatedAccount.model_validate(accounts.create(core, user, NewUser(**body.model_dump())))


@router.post("/import")
def import_users(body: Roster, core: CoreDep, user: User) -> list[RosterLine]:
    return [RosterLine.model_validate(line) for line in accounts.import_students(core, user, body.csv)]


@router.get("/{user_id}")
def get_user(user_id: str, core: CoreDep, user: User) -> Account:
    return Account.model_validate(accounts.get(core, user, user_id))


@router.patch("/{user_id}")
def update_user(user_id: str, body: AccountChange, core: CoreDep, user: User) -> Account:
    return Account.model_validate(accounts.update_profile(core, user, user_id, **body.model_dump(exclude_unset=True)))


@router.post("/{user_id}/reset-password")
def reset_password(user_id: str, core: CoreDep, user: User) -> CreatedAccount:
    return CreatedAccount.model_validate(accounts.reset_password(core, user, user_id))


@router.post("/{user_id}/active")
def set_user_active(user_id: str, body: ActiveChange, core: CoreDep, user: User) -> Account:
    return Account.model_validate(accounts.set_active(core, user, user_id, body.active))


@router.post("/{user_id}/role")
def set_user_role(user_id: str, body: RoleChange, core: CoreDep, user: User) -> Account:
    return Account.model_validate(accounts.set_role(core, user, user_id, body.role))


@router.get("/{user_id}/permissions")
def list_user_permissions(user_id: str, core: CoreDep, user: User, lab_id: str | None = None) -> UserPermissionsOut:
    return UserPermissionsOut.model_validate(permissions.list_user_permissions(core, user, user_id, lab_id=lab_id))


@router.put("/{user_id}/permissions/{action}")
def set_user_permission(user_id: str, action: str, body: PermissionOverrideIn, core: CoreDep, user: User) -> UserPermissionsOut:
    payload = permissions.set_user_permission(
        core, user, user_id, action, effect=body.effect, reason=body.reason, expires_at=body.expires_at,
    )
    return UserPermissionsOut.model_validate(payload)


@router.delete("/{user_id}/permissions/{action}", status_code=204)
def clear_user_permission(user_id: str, action: str, core: CoreDep, user: User) -> None:
    permissions.clear_user_permission(core, user, user_id, action)
