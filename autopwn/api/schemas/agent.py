"""Agent session, plan contract, tool run, HTTP flow, attachment, and skill schemas."""
from __future__ import annotations

from typing import Annotated, Literal

from pydantic import Field

from .common import In, Out

AgentMode = Literal["plan", "execute", "validate"]
TaskKlass = Literal["read", "session", "touch", "intrusive", "explore"]
TaskStatusKind = Literal["pending", "in_progress", "awaiting_approval", "done", "failed", "skipped"]


class NewSession(In):
    lab_id: Annotated[str, Field(max_length=32)]
    title: Annotated[str, Field(max_length=200)] = ""
    model_id: Annotated[str, Field(max_length=200)] = ""


class ModelChoice(In):
    model_id: Annotated[str | None, Field(max_length=200)] = None
    title: Annotated[str | None, Field(max_length=80)] = None


class ArchiveSession(In):
    archived: bool = True


AttachmentMime = Literal["image/png", "image/jpeg", "image/webp"]


class AttachmentIn(In):
    sha256: Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
    mime: AttachmentMime
    size: Annotated[int, Field(gt=0)]
    width: Annotated[int, Field(gt=0)]
    height: Annotated[int, Field(gt=0)]
    name: Annotated[str, Field(max_length=120)]
    alt: Annotated[str, Field(max_length=300)] = ""


class AttachmentOut(Out):
    sha256: str
    mime: AttachmentMime
    size: int
    width: int
    height: int
    name: str


class MessageAttachment(AttachmentOut):
    alt: str = ""


class SendMessage(In):
    text: Annotated[str, Field(min_length=1, max_length=10_000)]
    attachments: Annotated[list[AttachmentIn], Field(max_length=4)] = []


class Approve(In):
    rev: Annotated[int, Field(ge=1)]


class TaskOut(Out):
    id: str
    title: str
    why: str = ""
    klass: TaskKlass
    tools: list[str] = []
    targets: list[str] = []
    max_calls: int = 0
    done_when: str = ""
    status: TaskStatusKind = "pending"
    note: str = ""
    result_refs: list[str] = []


class PhaseOut(Out):
    title: str
    tasks: list[TaskOut] = []


class PlanOut(Out):
    rev: int
    kind: Literal["recon", "full"]
    goal: str
    phases: list[PhaseOut] = []
    last_id: int = 0


class PlanStateOut(Out):
    rev: int
    approved_rev: int | None
    mode: AgentMode
    plan: PlanOut | None


class ModeOut(Out):
    mode: AgentMode


class AgentSession(Out):
    id: str
    lab_id: str
    owner_id: str
    title: str
    model_id: str
    mode: AgentMode
    status: str
    plan_rev: int
    approved_rev: int | None
    created_at: float
    last_active_at: float
    read_only: bool = False
    read_only_reason: str = ""
    autonomy_mode: str = "supervised"
    archived: bool = False
    archived_at: float | None = None


class ToolCallSummary(Out):
    id: str
    name: str


class AgentMessage(Out):
    id: int
    role: Literal["user", "assistant", "tool", "system"]
    content: str
    attachments: list[MessageAttachment] = []
    tool_calls: list[ToolCallSummary] = []
    created_at: float


class PendingQuestion(Out):
    question: str
    options: list[str]


class AgentToolInfo(Out):
    name: str
    klass: Literal["read", "session", "touch", "intrusive"]
    category: str
    description: str
    modes: list[str]
    scoped: bool
    requires_approval: bool
    capability: str = ""
    mentionable: bool = False
    deprecated: bool = False


class ContextStats(Out):
    used_tokens: int
    limit_tokens: int
    pct: int
    has_summary: bool
    compacted_messages: int


class SessionDetail(AgentSession):
    messages: list[AgentMessage]
    memory: dict[str, list[str]]
    plan: PlanOut | None
    pending_question: PendingQuestion | None = None
    context: ContextStats | None = None


class AgentToolRun(Out):
    id: str
    session_id: str | None
    tool: str
    klass: str
    status: str
    task_ref: str | None
    result_ref: str
    screenshot_ref: str = ""
    duration_ms: float | None = None
    artifact_refs: list[str] = []
    flow_id: int | None = None
    error: str
    created_at: float
    finished_at: float | None


class Flow(Out):
    id: int
    method: str
    url: str
    host: str
    status: int | None
    verdict: str
    ts: float
    duration_ms: int | None = None


class FlowDetail(Flow):
    ip: str
    content_type: str
    reason: str
    req_headers: dict[str, object]
    resp_headers: dict[str, object]
    meta: dict[str, object]
    req_body_preview: str = ""
    resp_body_preview: str = ""


class SkillSummary(Out):
    slug: str
    scope: Literal["builtin", "shared", "personal"]
    title: str
    description: str
    modes: list[str]
    services: list[str]
    editable: bool


class SkillDetail(SkillSummary):
    body: str
    raw: str


class SkillWrite(In):
    markdown: Annotated[str, Field(min_length=1, max_length=16_384)]
