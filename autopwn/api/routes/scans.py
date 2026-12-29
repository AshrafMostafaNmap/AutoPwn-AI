from __future__ import annotations

from fastapi import APIRouter

from ...services import scans
from ...services.scans import ScanRequest
from ..deps import CoreDep, Cursor, Limit, User
from ..schemas import NewScan, PageOut, Scan, ScanDetail, StageRun

router = APIRouter(tags=["scans"])


@router.get("/labs/{lab_id}/scans")
def list_scans(lab_id: str, core: CoreDep, user: User, limit: Limit = 50, after: Cursor = None) -> PageOut[Scan]:
    return PageOut[Scan].model_validate(scans.listing(core, user, lab_id, limit=limit, after=after))


@router.post("/scans", status_code=202)
def start_scan(body: NewScan, core: CoreDep, user: User) -> Scan:
    return Scan.model_validate(scans.request(core, user, ScanRequest(body.lab_id, body.targets, list(body.techniques), body.rate_profile)))


@router.get("/scans/{scan_id}")
def get_scan(scan_id: str, core: CoreDep, user: User) -> ScanDetail:
    scan, runs = scans.get(core, user, scan_id)
    stages = [StageRun(stage=r.stage, status=r.status, started_at=r.started_at, finished_at=r.finished_at, error=r.error,
                       items=r.counts.get("items", 0), note=r.counts.get("note", ""), adapters=r.counts.get("adapters", {}))
              for r in runs]
    return ScanDetail(**Scan.model_validate(scan).model_dump(), stages=stages)


@router.post("/scans/{scan_id}/cancel")
def cancel_scan(scan_id: str, core: CoreDep, user: User) -> Scan:
    return Scan.model_validate(scans.cancel(core, user, scan_id))
