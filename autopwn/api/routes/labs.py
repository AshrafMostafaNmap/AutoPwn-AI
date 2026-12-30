from __future__ import annotations

from dataclasses import asdict

from fastapi import APIRouter

from ...services import assets, labs, overview, permissions, slices
from ...services.accounts import NewUser
from ...services.errors import Forbidden, Invalid
from ...services.labs import LabView
from ...services.llm_gateway import LlmGateway, Models
from ..deps import CoreDep, Cursor, Limit, User
from ..schemas import (
    AddedMember,
    Asset,
    Authorization,
    CatalogLab,
    CriticalityChange,
    Hosts,
    JoinRequest,
    JoinRequestIn,
    Lab,
    LabBudgetIn,
    LabBudgetOut,
    LabChange,
    LabDetail,
    Member,
    NewLab,
    NewMember,
    Overview,
    PageOut,
    PermissionsChange,
    RequestFilterStatus,
    Roster,
    RosterLine,
    Service,
    SliceBatchApplyIn,
    SliceBatchApplyOut,
    SliceBatchPreviewIn,
    SliceBatchPreviewOut,
    SliceChange,
)

router = APIRouter(tags=["labs"])


def _brief(v: LabView) -> dict[str, object]:
    return {"id": v.lab.id, "name": v.lab.name, "locked": v.lab.locked, "authorized": bool(v.lab.authorization), "role": v.access.role}


def _detail(v: LabView) -> LabDetail:
    lab, scope, mine = v.lab, v.access.scope, v.access.permissions
    hosts = {h: ip for h, ip in (lab.hosts or {}).items() if scope.check([ip]).allowed} if v.access.is_student else lab.hosts
    roe = {
        **asdict(v.access.roe),
        "autonomy_mode": v.access.autonomy_mode,
        "auto_approve_intrusive": v.access.auto_approve_intrusive,
        "student_slice_policy": v.access.student_slice_policy,
    }
    return LabDetail(**_brief(v), scope={"in_scope": scope.in_scope, "out_of_scope": scope.out_of_scope}, roe=roe, exposure=lab.exposure,
                     window=lab.window, hosts=hosts, authorization=lab.authorization, permissions=mine.as_dict() if mine else None,
                     slice=v.access.slice)


def _request(v: labs.JoinRequestView) -> JoinRequest:
    return JoinRequest(lab_id=v.lab_id, lab_name=v.lab_name, user=v.user, username=v.username,
                       status=v.status, note=v.note, requested_at=v.requested_at,
                       decided_by=v.decided_by, decided_at=v.decided_at)


# ── access requests: discover labs, request to join, admin approves/rejects ──

@router.get("/catalog")
def lab_catalog(core: CoreDep, user: User) -> list[CatalogLab]:
    """Every lab by name (and supervisor), with the caller's own join status. No scope or rules."""
    return [CatalogLab(lab_id=c.lab_id, name=c.name, supervisor=c.supervisor, status=c.status)
            for c in labs.catalog(core, user)]


@router.post("/catalog/{lab_id}/request", status_code=201)
def request_to_join(lab_id: str, body: JoinRequestIn, core: CoreDep, user: User) -> JoinRequest:
    return _request(labs.request_to_join(core, user, lab_id, body.note))


@router.get("/requests")
def list_requests(core: CoreDep, user: User, status: RequestFilterStatus = "pending") -> list[JoinRequest]:
    return [_request(r) for r in labs.join_requests(core, user, status)]


@router.post("/requests/{lab_id}/{user_id}/approve")
def approve_request(lab_id: str, user_id: str, core: CoreDep, user: User) -> JoinRequest:
    return _request(labs.approve_request(core, user, lab_id, user_id))


@router.post("/requests/{lab_id}/{user_id}/reject")
def reject_request(lab_id: str, user_id: str, core: CoreDep, user: User) -> JoinRequest:
    return _request(labs.reject_request(core, user, lab_id, user_id))


@router.get("/labs")
def list_labs(core: CoreDep, user: User) -> list[Lab]:
    return [Lab(**_brief(v)) for v in labs.listing(core, user)]


@router.post("/labs", status_code=201)
def create_lab(body: NewLab, core: CoreDep, user: User) -> LabDetail:
    return _detail(labs.get(core, user, labs.create(core, user, body.model_dump()).id))


@router.get("/labs/{lab_id}")
def get_lab(lab_id: str, core: CoreDep, user: User) -> LabDetail:
    return _detail(labs.get(core, user, lab_id))


def _update(core: CoreDep, user: User, lab_id: str, values: dict[str, object]) -> LabDetail:
    labs.update(core, user, lab_id, values)
    return _detail(labs.get(core, user, lab_id))


@router.patch("/labs/{lab_id}")
def update_lab(lab_id: str, body: LabChange, core: CoreDep, user: User) -> LabDetail:
    """Only the fields that are sent change."""
    return _update(core, user, lab_id, body.model_dump(exclude_unset=True))


@router.delete("/labs/{lab_id}", status_code=204)
def delete_lab(lab_id: str, core: CoreDep, user: User) -> None:
    labs.delete(core, user, lab_id)


@router.put("/labs/{lab_id}/authorization")
def set_authorization(lab_id: str, body: Authorization, core: CoreDep, user: User) -> LabDetail:
    return _update(core, user, lab_id, {"authorization": body.model_dump()})


@router.delete("/labs/{lab_id}/authorization", status_code=204)
def clear_authorization(lab_id: str, core: CoreDep, user: User) -> None:
    labs.clear_authorization(core, user, lab_id)


@router.put("/labs/{lab_id}/hosts")
def set_hosts(lab_id: str, body: Hosts, core: CoreDep, user: User) -> LabDetail:
    return _update(core, user, lab_id, {"hosts": body})


@router.post("/labs/{lab_id}/unlock")
def unlock_lab(lab_id: str, core: CoreDep, user: User) -> LabDetail:
    return _update(core, user, lab_id, {"locked": False})


@router.get("/labs/{lab_id}/overview")
def get_overview(lab_id: str, core: CoreDep, user: User) -> Overview:
    return Overview.model_validate(overview.get(core, user, lab_id))


@router.get("/labs/{lab_id}/members")
def list_members(lab_id: str, core: CoreDep, user: User) -> list[Member]:
    return [Member.model_validate(m) for m in labs.members(core, user, lab_id)]


@router.post("/labs/{lab_id}/members", status_code=201)
def add_member(lab_id: str, body: NewMember, core: CoreDep, user: User) -> AddedMember:
    given = body.permissions.model_dump(exclude_unset=True) if body.permissions else None
    if body.student is not None:
        member, made = labs.create_student(core, user, lab_id, NewUser(**body.student.model_dump()), permissions=given, slice=body.slice)
        return AddedMember(**Member.model_validate(member).model_dump(), password=made.password)
    if not body.username:
        raise Invalid("name an existing account, or describe a new student")
    member = labs.add_member(core, user, lab_id, body.username, body.access, permissions=given, slice=body.slice)
    return AddedMember(**Member.model_validate(member).model_dump())


@router.post("/labs/{lab_id}/members/import")
def import_members(lab_id: str, body: Roster, core: CoreDep, user: User) -> list[RosterLine]:
    return [RosterLine.model_validate(line) for line in labs.import_students(core, user, lab_id, body.csv)]


@router.delete("/labs/{lab_id}/members/{user_id}", status_code=204)
def remove_member(lab_id: str, user_id: str, core: CoreDep, user: User) -> None:
    labs.remove_member(core, user, lab_id, user_id)


@router.put("/labs/{lab_id}/members/{user_id}/permissions")
def set_permissions(lab_id: str, user_id: str, body: PermissionsChange, core: CoreDep, user: User) -> Member:
    """Only the permissions that are sent change."""
    return Member.model_validate(labs.set_permissions(core, user, lab_id, user_id, body.model_dump(exclude_unset=True)))


@router.put("/labs/{lab_id}/members/{user_id}/slice")
def set_slice(lab_id: str, user_id: str, body: SliceChange, core: CoreDep, user: User) -> Member:
    return Member.model_validate(
        labs.set_slice(core, user, lab_id, user_id, body.slice, expected_slice=body.expected_slice)
    )


@router.post("/labs/{lab_id}/members/slices/preview")
def preview_member_slices(
    lab_id: str,
    body: SliceBatchPreviewIn,
    core: CoreDep,
    user: User,
) -> SliceBatchPreviewOut:
    return SliceBatchPreviewOut.model_validate(slices.preview_student_slices(core, user, lab_id, body.csv))


@router.post("/labs/{lab_id}/members/slices/apply")
def apply_member_slices(
    lab_id: str,
    body: SliceBatchApplyIn,
    core: CoreDep,
    user: User,
) -> SliceBatchApplyOut:
    return SliceBatchApplyOut.model_validate(
        slices.apply_student_slices(core, user, lab_id, body.csv, body.snapshot_hash)
    )


@router.get("/labs/{lab_id}/assets")
def list_assets(lab_id: str, core: CoreDep, user: User, limit: Limit = 50, after: Cursor = None) -> PageOut[Asset]:
    page = assets.listing(core, user, lab_id, limit=limit, after=after)
    return PageOut(items=[_asset(v) for v in page.items], next=page.next)


def _asset(v: assets.AssetView) -> Asset:
    row = v.row
    return Asset(id=row.id, address=row.address, hostname=row.hostname, criticality=row.criticality, last_seen_at=row.last_seen_at,
                 services=[Service.model_validate(x) for x in v.services], findings=v.findings)


@router.patch("/assets/{asset_id}", status_code=204)
def set_criticality(asset_id: str, body: CriticalityChange, core: CoreDep, user: User) -> None:
    assets.set_criticality(core, user, asset_id, body.criticality)


@router.get("/labs/{lab_id}/budget")
def get_lab_budget(lab_id: str, core: CoreDep, user: User) -> LabBudgetOut:
    perms = permissions.my_permissions(core, user, lab_id=lab_id)
    level = str(perms["effective"].get("llm.usage.read", "none"))
    if level == "none":
        raise Forbidden("your role does not allow this (llm.usage.read)", "forbidden")
    own_only = level == "slice"
    token_budget = 0
    if own_only:
        view = labs.get(core, user, lab_id)
        token_budget = view.access.permissions.token_budget if view.access.permissions else 0
    return LabBudgetOut.model_validate(LlmGateway(core).budget(lab_id, user.id, token_budget, own_only=own_only))


@router.put("/labs/{lab_id}/budget")
def set_lab_budget(lab_id: str, body: LabBudgetIn, core: CoreDep, user: User) -> LabBudgetOut:
    perms = permissions.my_permissions(core, user)
    if str(perms["effective"].get("models.manage", "none")) == "none":
        raise Forbidden("your role does not allow this (models.manage)", "forbidden")
    labs.get(core, user, lab_id)
    gw = LlmGateway(core)
    Models(gw).set_lab_budget(user, lab_id, body.lab_budget)
    return LabBudgetOut.model_validate(gw.budget(lab_id, user.id, 0, own_only=False))
