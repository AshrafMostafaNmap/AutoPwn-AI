"""Purple-team IOC feed and export routes (ATT&CK Navigator, SARIF 2.1.0, IOC JSON/CSV)."""
from __future__ import annotations

from typing import Annotated, Literal

from fastapi import APIRouter, Query, Response

from ...services import purple
from ..deps import CoreDep, User
from ..schemas import IocEntryOut, IocFeedOut

router = APIRouter(tags=["purple"])


@router.get("/labs/{lab_id}/iocs")
def list_lab_iocs(lab_id: str, core: CoreDep, user: User, limit: Annotated[int, Query(ge=1, le=500)] = 100) -> IocFeedOut:
    items = purple.ioc_feed(core, user, lab_id, limit=limit)
    return IocFeedOut(lab_id=lab_id, items=[IocEntryOut.model_validate(item) for item in items])


@router.get("/labs/{lab_id}/exports/attack-layer", response_class=Response,
            responses={200: {"content": {"application/json": {"schema": {"type": "string"}}}}})
def export_attack_layer(lab_id: str, core: CoreDep, user: User) -> Response:
    raw, sha, filename = purple.export_attack_layer(core, user, lab_id)
    return Response(
        raw,
        media_type="application/json; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{filename}"', "X-SHA256": sha},
    )


@router.get("/labs/{lab_id}/exports/sarif", response_class=Response,
            responses={200: {"content": {"application/sarif+json": {"schema": {"type": "string"}}}}})
def export_sarif(lab_id: str, core: CoreDep, user: User) -> Response:
    raw, sha, filename = purple.export_sarif(core, user, lab_id)
    return Response(
        raw,
        media_type="application/sarif+json; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{filename}"', "X-SHA256": sha},
    )


@router.get("/labs/{lab_id}/exports/iocs", response_class=Response,
            responses={200: {"content": {"application/json": {"schema": {"type": "string"}}}}})
def export_iocs(lab_id: str, core: CoreDep, user: User, fmt: Literal["json", "csv"] = "json") -> Response:
    raw, sha, media, filename = purple.export_iocs(core, user, lab_id, fmt=fmt)
    return Response(
        raw,
        media_type=media,
        headers={"Content-Disposition": f'attachment; filename="{filename}"', "X-SHA256": sha},
    )
