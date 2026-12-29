"""Authentication, account, token, and granular permission override schemas."""
from __future__ import annotations

from typing import Annotated, Literal

from pydantic import Field

from .common import In, Out, Role

PermissionEffect = Literal["allow", "deny"]
AutonomyModeLabel = Literal["supervised", "cyber_range_auto"]


class Login(In):
    username: Annotated[str, Field(max_length=64)]
    password: Annotated[str, Field(max_length=256)]


class Me(Out):
    id: str
    username: str
    role: Role
    display_name: str
    must_change: bool


class Session(Out):
    access_token: str
    expires_in: int
    user: Me


class Account(Me):
    email: str
    student_number: str
    group_name: str
    active: bool
    created_at: float


class ProfileChange(In):
    display_name: Annotated[str | None, Field(max_length=120)] = None
    email: Annotated[str | None, Field(max_length=254)] = None


class AccountChange(ProfileChange):
    student_number: Annotated[str | None, Field(max_length=64)] = None
    group_name: Annotated[str | None, Field(max_length=120)] = None


class PasswordChange(In):
    current: Annotated[str, Field(max_length=256)]
    new: Annotated[str, Field(max_length=256)]


class NewStudent(In):
    username: Annotated[str, Field(max_length=32)]
    display_name: Annotated[str, Field(max_length=120)] = ""
    email: Annotated[str, Field(max_length=254)] = ""
    student_number: Annotated[str, Field(max_length=64)] = ""
    group_name: Annotated[str, Field(max_length=120)] = ""


class NewAccount(NewStudent):
    role: Role


class CreatedAccount(Out):
    """The temporary password is in this answer and nowhere else."""
    user: Account
    password: str


class RoleChange(In):
    role: Literal["admin", "supervisor", "viewer"]


class ActiveChange(In):
    active: bool


class Roster(In):
    csv: Annotated[str, Field(max_length=200_000, description="username, name, email, student number, group")]


class RosterLine(Out):
    username: str
    password: str
    error: str


class SignIn(Out):
    id: str
    ip: str
    user_agent: str
    created_at: float
    last_seen_at: float
    current: bool = False


class NewToken(In):
    name: Annotated[str, Field(max_length=80)]


class Token(Out):
    id: str
    name: str
    created_at: float
    last_used_at: float | None


class CreatedToken(Token):
    value: str


class PermissionOverrideIn(In):
    effect: PermissionEffect
    reason: Annotated[str, Field(max_length=280)] = ""
    expires_at: Annotated[float, Field(allow_inf_nan=False)] | None = None


class PermissionOverrideOut(Out):
    user_id: str
    action: str
    effect: PermissionEffect
    reason: str
    granted_by: str | None
    granted_at: float
    expires_at: float | None
    active: bool


class UserPermissionsOut(Out):
    user_id: str
    role: Role
    effective_role: Role
    active: bool
    lab_id: str | None
    effective: dict[str, str]
    sources: dict[str, str]
    overrides: list[PermissionOverrideOut]
    lab_locked: bool
    window_open: bool
    autonomy_mode: AutonomyModeLabel = "supervised"
    auto_approve_intrusive: bool = False


class MyPermissionsOut(UserPermissionsOut):
    pass
