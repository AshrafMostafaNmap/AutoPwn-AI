"""The agent's HTTP surface (docs/architecture/03-api-and-roles.md section 5).

Sessions, messages, the plan and its decisions, tool runs and flows. Everything is the caller's
own (a session that is not yours is 404); the services enforce it, the routes stay thin.
"""
from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, File, Query, Response, UploadFile
from fastapi.responses import JSONResponse

from ...domain import to_dict
from ...domain.agent_plan import from_dict_plan
from ...services import agent_plans, agent_sessions, compaction, labs, tool_runs, toolcatalog
from ...services.errors import Forbidden, Invalid, NotFound
from ...services.llm_gateway import gateway_for
from ..deps import CoreDep, Cursor, Limit, User
from ..schemas import (
    AgentMessage,
    AgentSession,
    AgentToolInfo,
    AgentToolRun,
    Approve,
    ArchiveSession,
    AttachmentOut,
    ContextStats,
    Flow,
    FlowDetail,
    MessageAttachment,
    ModelChoice,
    ModeOut,
    NewSession,
    PageOut,
    PendingQuestion,
    PlanOut,
    PlanStateOut,
    SendMessage,
    SessionDetail,
)
from ..schemas.agent import ToolCallSummary

router = APIRouter(prefix="/agent", tags=["agent"])


def _lab_autonomy(core: CoreDep, user: User, lab_id: str) -> tuple[bool, str, str]:
    try:
        view = labs.get(core, user, lab_id)
        return False, "", view.access.autonomy_mode
    except NotFound:
        return True, "removed_from_lab", "supervised"
    except Forbidden:
        return True, "permission_denied", "supervised"


def _session_out(
    row,
    *,
    read_only: bool = False,
    read_only_reason: str = "",
    autonomy_mode: str = "supervised",
) -> AgentSession:
    mem = getattr(row, "memory", None) or {}
    raw_archived = mem.get("archived_at") if isinstance(mem, dict) else None
    archived_at = float(raw_archived) if isinstance(raw_archived, (int, float)) and not isinstance(raw_archived, bool) else None
    base = AgentSession.model_validate(row).model_dump()
    base["read_only"] = read_only
    base["read_only_reason"] = read_only_reason
    base["autonomy_mode"] = autonomy_mode
    base["archived"] = archived_at is not None
    base["archived_at"] = archived_at
    return AgentSession(**base)


def _tool_call_summaries(raw: object) -> list[ToolCallSummary]:
    if not isinstance(raw, list):
        return []
    out: list[ToolCallSummary] = []
    for item in raw:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or "").strip()
        call_id = str(item.get("id") or "").strip()
        if name:
            out.append(ToolCallSummary(id=call_id, name=name))
    return out


def _message_out(row) -> AgentMessage:
    attachments = [MessageAttachment.model_validate(a) for a in (getattr(row, "attachments", None) or [])]
    return AgentMessage(
        id=row.id,
        role=row.role,
        content=row.content,
        attachments=attachments,
        tool_calls=_tool_call_summaries(getattr(row, "tool_calls", None)),
        created_at=row.created_at,
    )


@router.get("/tools")
def list_tools(user: User) -> list[AgentToolInfo]:
    _ = user
    return [AgentToolInfo(**item) for item in toolcatalog.public_catalog()]


@router.get("/sessions")
def list_sessions(
    core: CoreDep,
    user: User,
    lab_id: Annotated[str | None, Query(max_length=32)] = None,
    historical: bool = False,
    include_archived: bool = False,
    limit: Limit = 50,
    after: Cursor = None,
) -> PageOut[AgentSession]:
    if historical:
        pg = agent_sessions.listing_historical(core, user, limit=limit, after=after)
        items = [_session_out(r, read_only=True, read_only_reason="removed_from_lab") for r in pg.items]
        return PageOut[AgentSession](items=items, next=pg.next)
    if not lab_id:
        raise Invalid("lab_id is required unless historical=true", "missing_lab_id")
    pg = agent_sessions.listing(core, user, lab_id, limit=limit, after=after, include_archived=include_archived)
    read_only, reason, autonomy = _lab_autonomy(core, user, lab_id)
    items = [_session_out(r, read_only=read_only, read_only_reason=reason, autonomy_mode=autonomy) for r in pg.items]
    return PageOut[AgentSession](items=items, next=pg.next)


@router.post("/sessions", status_code=201)
def create_session(body: NewSession, core: CoreDep, user: User) -> AgentSession:
    row = agent_sessions.create(core, user, body.lab_id, title=body.title, model_id=body.model_id)
    _, _, autonomy = _lab_autonomy(core, user, body.lab_id)
    return _session_out(row, autonomy_mode=autonomy)


def _pending_question(status: str, messages: list) -> PendingQuestion | None:
    if status != "waiting_user" or not messages:
        return None
    last = messages[-1]
    if last.role != "assistant":
        return None
    for call in reversed(last.tool_calls or []):
        if isinstance(call, dict) and call.get("name") == "ask_user":
            args = call.get("arguments") or {}
            question = str(args.get("question", "")).strip()
            options = [str(o) for o in (args.get("options") or [])][:4]
            if question and 2 <= len(options) <= 4:
                return PendingQuestion(question=question, options=options)
    return None


@router.get("/sessions/{session_id}")
def get_session(session_id: str, core: CoreDep, user: User) -> SessionDetail:
    view = agent_sessions.get(core, user, session_id)
    row = view.row
    plan = from_dict_plan(row.plan)
    public_mem = {k: list(v) for k, v in (row.memory or {}).items()
                  if k in agent_sessions.MEMORY_KINDS and isinstance(v, list)}
    model_ctx = gateway_for(core).context_of(row.model_id) if row.model_id else None
    ctx_stats = ContextStats(**compaction.context_stats(row.memory, view.messages, model_context=model_ctx))
    autonomy = "supervised" if view.read_only else _lab_autonomy(core, user, row.lab_id)[2]
    base = _session_out(
        row, read_only=view.read_only, read_only_reason=view.read_only_reason, autonomy_mode=autonomy,
    ).model_dump()
    return SessionDetail(
        **base,
        messages=[_message_out(m) for m in view.messages],
        memory=public_mem,
        plan=PlanOut.model_validate(to_dict(plan)) if plan else None,
        pending_question=None if view.read_only else _pending_question(row.status, view.messages),
        context=ctx_stats,
    )


@router.post("/sessions/{session_id}/archive")
def archive_session(session_id: str, core: CoreDep, user: User, body: ArchiveSession | None = None) -> AgentSession:
    archived = body.archived if body is not None else True
    row = agent_sessions.archive_session(core, user, session_id, archived=archived)
    _, _, autonomy = _lab_autonomy(core, user, row.lab_id)
    return _session_out(row, autonomy_mode=autonomy)


@router.delete("/sessions/{session_id}", status_code=204)
def delete_session(session_id: str, core: CoreDep, user: User) -> None:
    agent_sessions.delete_session(core, user, session_id)


@router.post("/sessions/{session_id}/compact")
def compact_session(session_id: str, core: CoreDep, user: User) -> ContextStats:
    return ContextStats(**compaction.compact_session_now(core, user, session_id))


@router.patch("/sessions/{session_id}")
def choose_model(session_id: str, body: ModelChoice, core: CoreDep, user: User) -> AgentSession:
    row = agent_sessions.update_session(core, user, session_id, model_id=body.model_id, title=body.title)
    _, _, autonomy = _lab_autonomy(core, user, row.lab_id)
    return _session_out(row, autonomy_mode=autonomy)


@router.post("/sessions/{session_id}/attachments", status_code=201)
def upload_attachment(
    session_id: str,
    file: Annotated[UploadFile, File()],
    core: CoreDep,
    user: User,
) -> AttachmentOut:
    raw = file.file.read(agent_sessions.MAX_UPLOAD_BYTES + 1)
    return AttachmentOut(**agent_sessions.upload_attachment(core, user, session_id, raw, file.filename or ""))


@router.post("/sessions/{session_id}/messages", status_code=202)
def send_message(session_id: str, body: SendMessage, core: CoreDep, user: User) -> AgentSession:
    attachments = [a.model_dump() for a in body.attachments] if body.attachments else None
    row = agent_sessions.send(core, user, session_id, body.text, attachments=attachments)
    _, _, autonomy = _lab_autonomy(core, user, row.lab_id)
    return _session_out(row, autonomy_mode=autonomy)


@router.post("/sessions/{session_id}/resume", status_code=202)
def resume_session(session_id: str, core: CoreDep, user: User) -> AgentSession:
    row = agent_sessions.resume(core, user, session_id)
    _, _, autonomy = _lab_autonomy(core, user, row.lab_id)
    return _session_out(row, autonomy_mode=autonomy)


@router.post("/sessions/{session_id}/cancel")
def cancel_session(session_id: str, core: CoreDep, user: User) -> AgentSession:
    row = agent_sessions.cancel(core, user, session_id)
    _, _, autonomy = _lab_autonomy(core, user, row.lab_id)
    return _session_out(row, autonomy_mode=autonomy)


@router.get("/sessions/{session_id}/plan")
def get_plan(session_id: str, core: CoreDep, user: User) -> PlanStateOut:
    state = agent_plans.state(core, user, session_id)
    return PlanStateOut(
        rev=state.plan.rev if state.plan else 0,
        approved_rev=state.approved_rev,
        mode=state.mode.value,
        plan=PlanOut.model_validate(to_dict(state.plan)) if state.plan else None,
    )


@router.post("/sessions/{session_id}/plan/approve")
def approve_plan(session_id: str, body: Approve, core: CoreDep, user: User) -> PlanOut:
    plan = agent_plans.approve(core, user, session_id, body.rev)
    return PlanOut.model_validate(to_dict(plan))


@router.post("/sessions/{session_id}/plan/reopen")
def reopen_plan(session_id: str, core: CoreDep, user: User) -> ModeOut:
    state = agent_plans.reopen(core, user, session_id)
    return ModeOut(mode=state.mode.value)


@router.post("/sessions/{session_id}/tasks/{task_id}/skip")
def skip_task(session_id: str, task_id: str, core: CoreDep, user: User) -> PlanOut:
    return PlanOut.model_validate(to_dict(agent_plans.skip_task(core, user, session_id, task_id)))


def _tool_run_out(row) -> AgentToolRun:
    args = getattr(row, "args", None) or {}
    screenshot = str(args.get("_screenshot") or "")
    extra_refs = [str(x) for x in args.get("_artifacts", []) if isinstance(x, str) and x] if isinstance(args.get("_artifacts"), list) else []
    refs = list(dict.fromkeys([r for r in (row.result_ref, screenshot, *extra_refs) if r]))
    started, finished = getattr(row, "started_at", None), getattr(row, "finished_at", None)
    duration_ms = round((finished - started) * 1000, 1) if (started is not None and finished is not None and finished >= started) else None
    raw_flow = args.get("_flow_id")
    flow_id = raw_flow if isinstance(raw_flow, int) and not isinstance(raw_flow, bool) else None
    base = AgentToolRun.model_validate(row).model_dump()
    base["screenshot_ref"] = screenshot
    base["duration_ms"] = duration_ms
    base["artifact_refs"] = refs
    base["flow_id"] = flow_id
    return AgentToolRun(**base)


@router.get("/sessions/{session_id}/tool-runs")
def list_tool_runs(session_id: str, core: CoreDep, user: User, limit: Limit = 50, after: Cursor = None) -> PageOut[AgentToolRun]:
    pg = tool_runs.listing(core, user, session_id, limit=limit, after=after)
    return PageOut[AgentToolRun](items=[_tool_run_out(r) for r in pg.items], next=pg.next)


@router.get("/sessions/{session_id}/artifacts/{sha}")
def get_image_artifact(
    session_id: str,
    sha: str,
    core: CoreDep,
    user: User,
    download: Annotated[bool, Query()] = False,
) -> Response:
    raw, mime = agent_sessions.read_image_artifact(core, user, session_id, sha)
    headers = {
        "Content-Security-Policy": "default-src 'none'; sandbox",
        "X-Content-Type-Options": "nosniff",
        "Cache-Control": "private, max-age=3600",
    }
    if download:
        ext = agent_sessions.image_extension(mime)
        headers["Content-Disposition"] = f'attachment; filename="artifact-{sha[:12]}{ext}"'
    return Response(content=raw, media_type=mime, headers=headers)


@router.get("/sessions/{session_id}/artifacts/{sha}/json")
def get_json_artifact(
    session_id: str,
    sha: str,
    core: CoreDep,
    user: User,
) -> JSONResponse:
    envelope = agent_sessions.read_envelope_artifact(core, user, session_id, sha)
    headers = {
        "Content-Security-Policy": "default-src 'none'; sandbox",
        "X-Content-Type-Options": "nosniff",
        "Cache-Control": "private, max-age=3600",
    }
    return JSONResponse(content=envelope, headers=headers)


@router.get("/sessions/{session_id}/flows")
def list_flows(session_id: str, core: CoreDep, user: User, limit: Limit = 50, after: Cursor = None) -> PageOut[Flow]:
    return PageOut[Flow].model_validate(tool_runs.flows(core, user, session_id, limit=limit, after=after))


@router.get("/flows/{flow_id}")
def get_flow(flow_id: int, core: CoreDep, user: User) -> FlowDetail:
    row, req_preview, resp_preview = tool_runs.flow_detail(core, user, flow_id)
    return FlowDetail(**Flow.model_validate(row).model_dump(), ip=row.ip, content_type=row.content_type,
                      reason=row.reason, req_headers=dict(row.req_headers or {}),
                      resp_headers=dict(row.resp_headers or {}), meta=dict(row.meta or {}),
                      req_body_preview=req_preview, resp_body_preview=resp_preview)


@router.get("/tool-runs/{run_id}", tags=["agent"])
def get_tool_run(run_id: str, core: CoreDep, user: User) -> AgentToolRun:
    return _tool_run_out(tool_runs.visible(core, user, run_id))
