from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Query, Response

from ...services import findings
from ..deps import CoreDep, Cursor, Limit, User
from ..schemas import (
    Band,
    DefensiveOutcomeOut,
    Evidence,
    Finding,
    FindingChange,
    FindingDetail,
    FindingStatus,
    NewDefensiveOutcome,
    Observation,
    PageOut,
    Reason,
    Remediation,
    ResilienceDeltaOut,
    Scan,
    StatusChange,
)

router = APIRouter(tags=["findings"])
Word = Annotated[str | None, Query(max_length=64)]


def as_finding(view: findings.FindingView) -> Finding:
    fields = {name: getattr(view.row, name) for name in Finding.model_fields if name not in ("address", "hostname", "port")}
    return Finding(**fields, address=view.address, hostname=view.hostname, port=view.port)


@router.get("/labs/{lab_id}/findings")
def list_findings(lab_id: str, core: CoreDep, user: User, status: FindingStatus | None = None, band: Band | None = None,
                  address: Word = None, owner: Word = None, limit: Limit = 50, after: Cursor = None) -> PageOut[Finding]:
    page = findings.listing(core, user, lab_id, status=status, band=band, address=address, owner_id=owner, limit=limit, after=after)
    return PageOut(items=[as_finding(v) for v in page.items], next=page.next)


@router.get("/findings/{finding_id}")
def get_finding(finding_id: str, core: CoreDep, user: User) -> FindingDetail:
    d = findings.get(core, user, finding_id)
    row = d.view.row
    return FindingDetail(**as_finding(d.view).model_dump(), remediation_note=row.remediation_note, accepted_until=row.accepted_until,
                         observations=[Observation.model_validate(o) for o in d.observations],
                         history=[FindingChange.model_validate(e) for e in d.history],
                         evidence=[Evidence.model_validate(e) for e in d.evidence], raw_allowed=d.raw_allowed,
                         defensive_outcomes=[DefensiveOutcomeOut.model_validate(o) for o in d.defensive_outcomes],
                         resilience_delta=ResilienceDeltaOut.model_validate(d.resilience_delta) if d.resilience_delta else None)


@router.get("/findings/{finding_id}/evidence/{sha256}", response_class=Response,
            responses={200: {"content": {"text/plain": {"schema": {"type": "string"}}}}})
def get_raw_evidence(finding_id: str, sha256: str, core: CoreDep, user: User) -> Response:
    """Always as plain text: what a target answered must never run in the browser."""
    return Response(findings.raw_evidence(core, user, finding_id, sha256), media_type="text/plain; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="{sha256[:16]}.txt"'})


@router.post("/findings/{finding_id}/status", status_code=204)
def set_finding_status(finding_id: str, body: StatusChange, core: CoreDep, user: User) -> None:
    findings.decide(core, user, finding_id, body.status, body.reason, body.until)


@router.post("/findings/{finding_id}/remediation", status_code=204)
def set_remediation(finding_id: str, body: Remediation, core: CoreDep, user: User) -> None:
    findings.set_remediation(core, user, finding_id, body.note)


@router.post("/findings/{finding_id}/defensive", status_code=201)
def record_defensive_outcome(finding_id: str, body: NewDefensiveOutcome, core: CoreDep, user: User) -> DefensiveOutcomeOut:
    out = findings.record_defensive_outcome(
        core, user, finding_id, body.outcome,
        detection_latency_s=body.detection_latency_s,
        detection_rule=body.detection_rule,
        tuning_notes=body.tuning_notes,
        attack_techniques=body.attack_techniques,
        new_cycle=body.new_cycle,
        revises=body.revises,
    )
    return DefensiveOutcomeOut.model_validate(out)


@router.post("/findings/{finding_id}/retest", status_code=202)
def retest_finding(finding_id: str, core: CoreDep, user: User) -> Scan:
    return Scan.model_validate(findings.retest(core, user, finding_id))


@router.post("/findings/{finding_id}/signoff", status_code=204)
def sign_off_finding(finding_id: str, body: Reason, core: CoreDep, user: User) -> None:
    findings.sign_off(core, user, finding_id, body.reason)
