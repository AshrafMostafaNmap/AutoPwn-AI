"""The AI buttons and the model picker (03 section 5). The call runs in the agent container."""
from __future__ import annotations

from fastapi import APIRouter

from ...services import ai
from ..deps import CoreDep, User
from ..schemas import AiAnswer, AvailableModel

router = APIRouter(tags=["ai"])


@router.post("/findings/{finding_id}/explain", status_code=202)
def explain_finding(finding_id: str, core: CoreDep, user: User) -> AiAnswer:
    return AiAnswer.model_validate(ai.request(core, user, "explain", finding_id))


@router.post("/scans/{scan_id}/summary", status_code=202)
def summarize_scan(scan_id: str, core: CoreDep, user: User) -> AiAnswer:
    return AiAnswer.model_validate(ai.request(core, user, "summary", scan_id))


@router.get("/llm/available")
def available_models(core: CoreDep, user: User, lab_id: str) -> list[AvailableModel]:
    """The approved models a user of this lab may pick for a session."""
    return [AvailableModel.model_validate(item) for item in ai.available_models(core, user, lab_id)]
