"""Schedules, approvals, alerts, reports and the audit trail."""
from __future__ import annotations

from typing import Annotated, Literal

from fastapi import APIRouter, Query, Response
from fastapi.responses import StreamingResponse

from ...services import alerts, approvals, audit, reports, schedules
from ..deps import CoreDep, Cursor, Limit, User
from ..schemas import (
    Alert,
    Approval,
    AuditEntry,
    Decision,
    NewReport,
    PageOut,
    Report,
    Schedule,
    ScheduleCreate,
    SchedulePatch,
    Verified,
)

router = APIRouter()
Word = Annotated[str | None, Query(max_length=64)]


@router.get("/labs/{lab_id}/schedules", tags=["schedules"])
def list_schedules(lab_id: str, core: CoreDep, user: User) -> list[Schedule]:
    return [Schedule.model_validate(row) for row in schedules.listing(core, user, lab_id)]


@router.post("/labs/{lab_id}/schedules", status_code=201, tags=["schedules"])
def create_schedule(lab_id: str, body: ScheduleCreate, core: CoreDep, user: User) -> Schedule:
    return Schedule.model_validate(schedules.create(core, user, lab_id, body.model_dump()))


@router.patch("/schedules/{schedule_id}", tags=["schedules"])
def update_schedule(schedule_id: str, body: SchedulePatch, core: CoreDep, user: User) -> Schedule:
    return Schedule.model_validate(schedules.update(core, user, schedule_id, body.model_dump(exclude_unset=True)))


@router.delete("/schedules/{schedule_id}", status_code=204, tags=["schedules"])
def delete_schedule(schedule_id: str, core: CoreDep, user: User) -> None:
    schedules.delete(core, user, schedule_id)


def _approval(v: approvals.ApprovalView) -> Approval:
    return Approval(**{name: getattr(v.row, name) for name in Approval.model_fields if name != "finding"}, finding=v.finding)


@router.get("/labs/{lab_id}/approvals", tags=["approvals"])
def list_approvals(lab_id: str, core: CoreDep, user: User, status: Literal["pending", "approved", "denied", "expired"] | None = None,
                   limit: Limit = 50, after: Cursor = None) -> PageOut[Approval]:
    page = approvals.listing(core, user, lab_id, status=status, limit=limit, after=after)
    return PageOut(items=[_approval(v) for v in page.items], next=page.next)


@router.get("/labs/{lab_id}/approvals/mine", tags=["approvals"])
def list_my_approvals(lab_id: str, core: CoreDep, user: User, status: Literal["pending", "approved", "denied", "expired"] | None = None,
                      limit: Limit = 50, after: Cursor = None) -> PageOut[Approval]:
    page = approvals.my_approvals(core, user, lab_id, status=status, limit=limit, after=after)
    return PageOut(items=[_approval(v) for v in page.items], next=page.next)


@router.post("/approvals/{approval_id}/decide", status_code=204, tags=["approvals"])
def decide_approval(approval_id: str, body: Decision, core: CoreDep, user: User) -> None:
    approvals.decide(core, user, approval_id, body.approve, body.reason)


@router.get("/labs/{lab_id}/alerts", tags=["alerts"])
def list_alerts(lab_id: str, core: CoreDep, user: User, open: bool = False, limit: Limit = 50, after: Cursor = None) -> PageOut[Alert]:
    return PageOut[Alert].model_validate(alerts.listing(core, user, lab_id, open_only=open, limit=limit, after=after))


@router.post("/alerts/{alert_id}/ack", tags=["alerts"])
def acknowledge_alert(alert_id: int, core: CoreDep, user: User) -> Alert:
    return Alert.model_validate(alerts.acknowledge(core, user, alert_id))


@router.get("/labs/{lab_id}/reports", tags=["reports"])
def list_reports(lab_id: str, core: CoreDep, user: User, limit: Limit = 50, after: Cursor = None) -> PageOut[Report]:
    return PageOut[Report].model_validate(reports.listing(core, user, lab_id, limit=limit, after=after))


@router.post("/labs/{lab_id}/reports", status_code=201, tags=["reports"])
def create_report(lab_id: str, body: NewReport, core: CoreDep, user: User) -> Report:
    return Report.model_validate(reports.create(core, user, lab_id, body.kind))


@router.get("/reports/{report_id}/download", tags=["reports"], response_class=Response,
            responses={200: {"content": {"text/markdown": {"schema": {"type": "string"}}}}})
def download_report(report_id: str, core: CoreDep, user: User) -> Response:
    row, body = reports.read(core, user, report_id)
    name = f'attachment; filename="{row.kind}-{row.sha256[:8]}.md"'
    return Response(body, media_type="text/markdown; charset=utf-8", headers={"Content-Disposition": name, "X-SHA256": row.sha256})


@router.get("/labs/{lab_id}/audit", tags=["audit"])
def list_lab_audit(lab_id: str, core: CoreDep, user: User, action: Word = None, actor: Word = None, limit: Limit = 50,
                   after: Cursor = None) -> PageOut[AuditEntry]:
    return PageOut[AuditEntry].model_validate(audit.listing(core, user, lab_id, action=action, who=actor, limit=limit, after=after))


@router.get("/audit", tags=["audit"])
def list_audit(core: CoreDep, user: User, action: Word = None, actor: Word = None, limit: Limit = 50, after: Cursor = None) -> PageOut[AuditEntry]:
    return PageOut[AuditEntry].model_validate(audit.listing(core, user, action=action, who=actor, limit=limit, after=after))


@router.get("/audit/verify", tags=["audit"])
def verify_audit(core: CoreDep, user: User) -> Verified:
    return Verified.model_validate(audit.verify(core, user))


@router.get("/audit/export", tags=["audit"], response_class=StreamingResponse,
            responses={200: {"content": {"application/x-ndjson": {"schema": {"type": "string"}}}}})
def export_audit(core: CoreDep, user: User, lab_id: Word = None) -> StreamingResponse:
    return StreamingResponse(audit.export(core, user, lab_id), media_type="application/x-ndjson",
                             headers={"Content-Disposition": 'attachment; filename="audit.jsonl"'})
