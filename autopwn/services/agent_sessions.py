"""Agent sessions: a chat plus a plan, one per conversation. Everything here is the owner's own (N5)."""
from __future__ import annotations

import io
import json
import os
import re
import struct
import threading
import warnings
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from sqlalchemy import exists, select
from sqlalchemy.orm import Session

from ..db.files import Tampered
from ..db.paging import Page, page
from ..db.tables import AgentMessage, AgentSession, Approval, LabAccess, ToolRun, new_id
from ..domain.agent_plan import Mode
from . import audit, events
from .access import authorize, historical_session
from .core import Actor, Core
from .errors import Conflict, Forbidden, Invalid, NotFound
from .queue import AGENT_TURN

ACTIVE = ("running", "waiting_user", "awaiting_approval")
PAUSED = ("paused", "error", "idle")


@dataclass(frozen=True)
class SessionView:
    row: AgentSession
    messages: list[AgentMessage]
    read_only: bool = False
    read_only_reason: str = ""


def _mine(s: Session, actor: Actor, session_id: str, *, lock: bool = False, for_delete: bool = False) -> AgentSession:
    query = select(AgentSession).where(AgentSession.id == session_id)
    if lock:
        query = query.with_for_update() if for_delete else query.with_for_update(key_share=True)
    row = s.scalars(query).one_or_none()
    if row is None or row.owner_id != actor.id:
        raise NotFound("no such session")
    return row


def mine_locked(s: Session, actor: Actor, session_id: str) -> AgentSession:
    """Service-internal helper returning the owner's session row locked for update."""
    return _mine(s, actor, session_id, lock=True)


def require_writable_session(
    s: Session,
    actor: Actor,
    session_id: str,
    *,
    lock: bool = False,
    for_delete: bool = False,
) -> AgentSession:
    """Authorize an owned session for mutation; removed members get 403 `lab_access_revoked` (Q4)."""
    row, read_only, reason = historical_session(s, actor, session_id, lock=lock, for_delete=for_delete)
    if read_only:
        if reason == "removed_from_lab":
            raise Forbidden("your access to this lab was revoked", "lab_access_revoked")
        if reason == "no_slice_assigned":
            raise Forbidden(
                "no target slice is assigned in this lab; access is read-only until a supervisor assigns targets",
                "no_slice_assigned",
            )
        if reason == "ai_disabled":
            raise Forbidden("your permissions in this lab do not include the agent", "not_permitted")
        raise Forbidden("your role does not allow this (agent.chat)", "forbidden")
    return row


def check_chat_access(s: Session, actor: Actor, lab_id: str) -> None:
    """Ensure the actor still holds agent.chat access and AI permission in this lab."""
    access = authorize(s, actor, "agent.chat", lab_id)
    if access.permissions and not access.permissions.ai:
        raise Forbidden("your permissions in this lab do not include the agent", "not_permitted")


def create(core: Core, actor: Actor, lab_id: str, *, title: str = "", model_id: str = "") -> AgentSession:
    with core.db.session() as s:
        check_chat_access(s, actor, lab_id)
        if model_id:
            _check_model(core, model_id)
        cleaned = clean_title(title) if title else ""
        if "«secret:" in cleaned.lower():
            cleaned = ""
        row = AgentSession(id=new_id(), lab_id=lab_id, owner_id=actor.id, title=cleaned, model_id=model_id,
                           mode=Mode.PLAN.value, status="idle", created_at=core.clock(), last_active_at=core.clock())
        s.add(row)
        s.flush()
        audit.record(core, s, actor, "agent.session_started", lab_id, session=row.id)
        return row


def _check_model(core: Core, model_id: str) -> None:
    from .llm_gateway import LlmGateway
    if model_id not in LlmGateway(core).approved():
        raise Forbidden(f"'{model_id}' is not an approved model", "model_not_approved")


def clean_title(raw: str, *, max_len: int = 80) -> str:
    """Normalize a chat session title: single line, no markdown/quotes/control chars, bounded length."""
    first_line = next((ln.strip() for ln in str(raw or "").splitlines() if ln.strip()), "")
    stripped = re.sub(r"[\x00-\x1f\x7f]+", " ", first_line)
    stripped = stripped.strip().strip('"\'`*#_').strip()
    stripped = re.sub(r"[*`]+", "", stripped)
    stripped = re.sub(r"\s+", " ", stripped).rstrip(".!?:;,'\"").strip()
    return stripped[:max_len].strip()


def update_session(
    core: Core,
    actor: Actor,
    session_id: str,
    *,
    model_id: str | None = None,
    title: str | None = None,
) -> AgentSession:
    """Update the owner's session model and/or title. Manual rename prevents later auto-title overwrite."""
    cleaned_title: str | None = None
    if title is not None:
        cleaned_title = clean_title(title)
        if not cleaned_title:
            raise Invalid("title cannot be empty", "invalid_title")
    lab_id = ""
    status = ""
    with core.db.session() as s:
        row = require_writable_session(s, actor, session_id, lock=True)
        if model_id is not None and model_id:
            _check_model(core, model_id)
        if model_id is not None:
            row.model_id = model_id
        if cleaned_title is not None:
            row.title = cleaned_title
            mem = dict(row.memory or {})
            mem["title_auto_done"] = True
            row.memory = mem
            lab_id, status = row.lab_id, row.status
    if cleaned_title is not None and lab_id:
        events.publish(core, lab_id, "session.updated", owner=actor.id, session=session_id, status=status, title=cleaned_title)
    return row


def note_auto_title_attempt(core: Core, session_id: str, *, max_attempts: int = 2) -> None:
    """Record a failed or rejected auto-title attempt so later turns stop retrying forever."""
    with core.db.session() as s:
        row = s.scalars(select(AgentSession).where(AgentSession.id == session_id).with_for_update(key_share=True)).one_or_none()
        if row is None or (row.memory or {}).get("title_auto_done"):
            return
        mem = dict(row.memory or {})
        attempts = int(mem.get("title_auto_attempts") or 0) + 1
        mem["title_auto_attempts"] = attempts
        if attempts >= max_attempts:
            mem["title_auto_done"] = True
        row.memory = mem


def set_auto_title(core: Core, session_id: str, raw_title: str, *, owner_id: str, lab_id: str) -> str | None:
    """Persist an AI-generated English title once, never overwriting manual renames or storing placeholders."""
    cleaned = clean_title(raw_title)
    if not cleaned or "«secret:" in cleaned.lower():
        note_auto_title_attempt(core, session_id)
        return None
    status = ""
    with core.db.session() as s:
        row = s.scalars(select(AgentSession).where(AgentSession.id == session_id).with_for_update(key_share=True)).one_or_none()
        if row is None or (row.memory or {}).get("title_auto_done"):
            return None
        row.title = cleaned
        mem = dict(row.memory or {})
        mem["title_auto_done"] = True
        row.memory = mem
        status = row.status
    events.publish(core, lab_id, "session.updated", owner=owner_id, session=session_id, status=status, title=cleaned)
    return cleaned


def set_model(core: Core, actor: Actor, session_id: str, model_id: str) -> AgentSession:
    return update_session(core, actor, session_id, model_id=model_id)


def listing(
    core: Core,
    actor: Actor,
    lab_id: str,
    *,
    limit: int = 50,
    after: str | None = None,
    include_archived: bool = False,
) -> Page[AgentSession]:
    """Owner's sessions in `lab_id`; removed members may list only if they own >= 1 historical session (Q4),
    and active students awaiting slice assignment may read their own session list in read-only mode."""
    with core.db.session() as s:
        try:
            authorize(s, actor, "agent.chat", lab_id)
        except Forbidden as exc:
            if exc.code != "no_slice_assigned":
                has_own = s.scalar(
                    select(AgentSession.id)
                    .where(AgentSession.lab_id == lab_id, AgentSession.owner_id == actor.id)
                    .limit(1)
                )
                if has_own is None:
                    raise
        except NotFound:
            has_own = s.scalar(
                select(AgentSession.id)
                .where(AgentSession.lab_id == lab_id, AgentSession.owner_id == actor.id)
                .limit(1)
            )
            if has_own is None:
                raise
        query = select(AgentSession).where(AgentSession.lab_id == lab_id, AgentSession.owner_id == actor.id)
        if not include_archived:
            query = query.where(AgentSession.memory["archived_at"].as_string().is_(None))
        return page(s, query, (AgentSession.last_active_at, AgentSession.id), limit=limit, after=after)


def listing_historical(
    core: Core,
    actor: Actor,
    *,
    limit: int = 50,
    after: str | None = None,
) -> Page[AgentSession]:
    """Owner's sessions across labs they are no longer a member of (Q4)."""
    from .permissions import effective_permissions

    with core.db.session() as s:
        eff = effective_permissions(s, actor)
        if not eff.active or eff.effective_role == "admin":
            return Page([], None)
        member_exists = exists().where(LabAccess.lab_id == AgentSession.lab_id, LabAccess.user_id == actor.id)
        query = select(AgentSession).where(AgentSession.owner_id == actor.id, ~member_exists)
        return page(s, query, (AgentSession.last_active_at, AgentSession.id), limit=limit, after=after)


def get(core: Core, actor: Actor, session_id: str, *, messages: int = 200) -> SessionView:
    with core.db.session() as s:
        row, read_only, reason = historical_session(s, actor, session_id)
        recent = s.scalars(select(AgentMessage).where(AgentMessage.session_id == session_id)
                           .order_by(AgentMessage.id.desc()).limit(messages)).all()
        return SessionView(row, list(reversed(recent)), read_only=read_only, read_only_reason=reason)


def cancel_pending_runs(
    s: Session,
    session_id: str,
    now: float,
    *,
    reason: str = "session cancelled",
) -> list[ToolRun]:
    """Cancel queued/awaiting_approval tool runs and expire their pending Approval rows."""
    pending_runs = s.scalars(select(ToolRun).where(
        ToolRun.session_id == session_id,
        ToolRun.status.in_(("queued", "awaiting_approval")),
    )).all()
    approval_ids = [r.approval_id for r in pending_runs if r.approval_id]
    for tr in pending_runs:
        tr.status = "cancelled"
        tr.error = tr.error or reason
        tr.finished_at = now
    if approval_ids:
        for ap in s.scalars(select(Approval).where(
            Approval.id.in_(approval_ids), Approval.status == "pending",
        )).all():
            ap.status = "expired"
            ap.decided_at = now
            ap.reason = ap.reason or reason
    return list(pending_runs)


def send(
    core: Core,
    actor: Actor,
    session_id: str,
    text: str,
    *,
    attachments: list[dict] | None = None,
) -> AgentSession:
    """Add the operator's message (plus optional validated images) and wake the agent. `/compact` compacts now."""
    text = text.strip()
    if not 0 < len(text) <= 10_000:
        raise Invalid("a message is 1 to 10000 characters")
    if text.lower() == "/compact":
        if attachments:
            raise Invalid("attachments cannot be combined with /compact", "invalid_attachment")
        from . import compaction
        compaction.compact_session_now(core, actor, session_id)
        return get(core, actor, session_id, messages=0).row
    now = core.clock()
    with core.db.session() as s:
        row = require_writable_session(s, actor, session_id, lock=True)
        clean_attachments = _validate_attachments(core, s, row, attachments)
        mem = dict(row.memory or {})
        waiting = [r for r in mem.get("waiting_on", []) if isinstance(r, str)]
        if row.status in ("running", "awaiting_approval") or waiting:
            # F3: interrupt whatever the agent is doing and restart with this message, instead of
            # refusing. Bump the turn generation so the watcher cancels the in-flight turn (status
            # stays "running", so a status change alone wouldn't), clear what it was waiting on, and
            # cancel queued/awaiting_approval runs (expiring their pending Approval rows) so nothing
            # stale can resume or be approved after the session moved on.
            mem["turn_gen"] = int(mem.get("turn_gen", 0)) + 1
            mem["waiting_on"] = []
            mem["completed_wait_runs"] = []
            row.memory = mem
            cancel_pending_runs(s, session_id, now, reason="turn interrupted")
            audit.record(core, s, actor, "agent.turn_interrupted", row.lab_id, session=session_id)
        s.add(AgentMessage(
            session_id=session_id,
            role="user",
            content=text,
            attachments=clean_attachments,
            created_at=now,
        ))
        row.status, row.last_active_at = "running", now
        lab_id = row.lab_id
    _wake(core, session_id, lab_id, actor.id)
    return row


def resume(core: Core, actor: Actor, session_id: str) -> AgentSession:
    """Continue a session that paused at a limit (Continue button)."""
    with core.db.session() as s:
        row = require_writable_session(s, actor, session_id, lock=True)
        if row.status in ACTIVE and row.status != "waiting_user":
            raise Conflict("the agent is not paused", "not_paused")
        row.status, row.last_active_at = "running", core.clock()
        lab_id = row.lab_id
    _wake(core, session_id, lab_id, actor.id)
    return row


def cancel(core: Core, actor: Actor, session_id: str) -> AgentSession:
    now = core.clock()
    with core.db.session() as s:
        row = require_writable_session(s, actor, session_id, lock=True)
        mem = dict(row.memory or {})
        mem["turn_gen"] = int(mem.get("turn_gen", 0)) + 1
        mem["waiting_on"] = []
        mem["completed_wait_runs"] = []
        row.memory = mem
        cancel_pending_runs(s, session_id, now, reason="session cancelled")
        row.status, row.last_active_at = "idle", now
        audit.record(core, s, actor, "agent.session_cancelled", row.lab_id, session=session_id)
        lab_id = row.lab_id
    events.publish(core, lab_id, "session.updated", owner=actor.id, session=session_id, status="idle")
    return row


def archive_session(core: Core, actor: Actor, session_id: str, *, archived: bool = True) -> AgentSession:
    """Toggle `memory["archived_at"]` on an owned writable session."""
    now = core.clock()
    with core.db.session() as s:
        row = require_writable_session(s, actor, session_id, lock=True)
        mem = dict(row.memory or {})
        if archived:
            mem["archived_at"] = now
        else:
            mem.pop("archived_at", None)
        row.memory = mem
        row.last_active_at = now
        audit.record(core, s, actor, "agent.session_archived" if archived else "agent.session_unarchived",
                     row.lab_id, session=session_id)
        return row


def delete_session(core: Core, actor: Actor, session_id: str) -> None:
    """Delete an inactive owned session and wipe its encrypted session vault on disk."""
    from .vault_store import VaultStore

    with core.db.session() as s:
        row = require_writable_session(s, actor, session_id, lock=True, for_delete=True)
        live_run = s.scalar(select(ToolRun.id).where(
            ToolRun.session_id == session_id,
            ToolRun.status.in_(("queued", "running", "awaiting_approval")),
        ).limit(1))
        if (row.status in ACTIVE and row.status != "waiting_user") or live_run is not None:
            raise Conflict("cancel the active session before deleting it", "session_active")
        lab_id = row.lab_id
        s.delete(row)
        s.flush()
        audit.record(core, s, actor, "agent.session_deleted", lab_id, session=session_id)
    VaultStore.from_core(core).delete(session_id)


def _wake(core: Core, session_id: str, lab_id: str, owner_id: str) -> None:
    events.publish(core, lab_id, "session.updated", owner=owner_id, session=session_id, status="running")
    try:
        core.queue.send(AGENT_TURN, session_id, queue="agent")
    except Exception:
        with core.db.session() as s:
            row = s.get(AgentSession, session_id)
            if row is not None:
                row.status = "error"
        raise Conflict("the agent is not reachable, try again shortly", "agent_unavailable") from None


def resume_after_run(core: Core, run_id: str) -> None:
    """A background tool run finished: wake the session that was waiting on it, once nothing else is pending.

    Called by the worker, so a queue hiccup must not fail the tool run (the Conflict is swallowed; a later
    nudge or beat sweep recovers it). A session blocked on a user question (not in `waiting_on`) is never resumed."""
    with core.db.session() as s:
        run = s.get(ToolRun, run_id)
        if run is None or not run.session_id:
            return
        row = s.scalars(select(AgentSession).where(AgentSession.id == run.session_id).with_for_update(key_share=True)).one_or_none()
        if row is None:
            return
        waiting = [r for r in (row.memory or {}).get("waiting_on", []) if isinstance(r, str)]
        if run_id not in waiting:                                   # it was not blocking this session
            return
        remaining = [r for r in waiting if r != run_id]
        completed = [r for r in (row.memory or {}).get("completed_wait_runs", []) if isinstance(r, str)]
        completed = list(dict.fromkeys([*completed, run_id]))[-8:]
        row.memory = {**(row.memory or {}), "waiting_on": remaining, "completed_wait_runs": completed}
        if remaining or row.status not in ("waiting_user", "paused"):
            return
        row.status, session_id, lab_id, owner_id = "running", row.id, row.lab_id, row.owner_id
    try:
        _wake(core, session_id, lab_id, owner_id)
    except Conflict:                                                # queue down: leave it for a nudge/beat sweep
        pass


def resume_stranded(core: Core, *, stale_after: int = 900) -> int:
    """Beat backstop: wake waiting/paused sessions whose awaited runs finished, and pause stale
    running sessions with no live tool runs (e.g. crashed agent worker)."""
    now = core.clock()
    paused_events: list[tuple[str, str, str]] = []
    with core.db.session() as s:
        rows = s.scalars(select(AgentSession).where(AgentSession.status.in_(("waiting_user", "paused")))).all()
        stranded = []
        for row in rows:
            waiting = [r for r in (row.memory or {}).get("waiting_on", []) if isinstance(r, str)]
            if not waiting:
                continue
            live = s.scalars(select(ToolRun.id).where(
                ToolRun.id.in_(waiting), ToolRun.status.in_(("queued", "running", "awaiting_approval")))).all()
            if not live:                                            # every awaited run has finished (or vanished)
                stranded.append((row.id, waiting))
        running_rows = s.scalars(select(AgentSession).where(
            AgentSession.status == "running",
            AgentSession.last_active_at < now - stale_after,
        )).all()
        for row in running_rows:
            has_live = s.scalar(select(ToolRun.id).where(
                ToolRun.session_id == row.id,
                ToolRun.status.in_(("queued", "running", "awaiting_approval")),
            ).limit(1))
            if has_live is None:
                row.status = "paused"
                paused_events.append((row.lab_id, row.owner_id, row.id))
    for _, waiting in stranded:
        for run_id in waiting:
            resume_after_run(core, run_id)
    for lab_id, owner_id, sid in paused_events:
        events.publish(core, lab_id, "session.updated", owner=owner_id, session=sid, status="paused")
    return len(stranded) + len(paused_events)


# ── used by the agent loop (it runs as the owner) ──

def post(s: Session, session_id: str, role: str, content: str = "", *, tool_calls: list | None = None,
         tokens_in: int = 0, tokens_out: int = 0, at: float = 0.0) -> AgentMessage:
    row = AgentMessage(session_id=session_id, role=role, content=content, tool_calls=tool_calls or [],
                       tokens_in=tokens_in, tokens_out=tokens_out, created_at=at)
    s.add(row)
    s.flush()
    return row


def set_status(core: Core, session_id: str, status: str, *, owner_id: str, lab_id: str) -> None:
    with core.db.session() as s:
        row = s.get(AgentSession, session_id)
        if row is not None:
            row.status, row.last_active_at = status, core.clock()
    events.publish(core, lab_id, "session.updated", owner=owner_id, session=session_id, status=status)


MEMORY_KINDS = ("inventory", "hypothesis", "tried", "note")
MEMORY_CAP = 100                        # keep the working memory bounded
MAX_UPLOAD_BYTES = 5 * 1024 * 1024
MAX_ENVELOPE_BYTES = 2 * 1024 * 1024
MAX_ATTACHMENTS_PER_MESSAGE = 4
MAX_IMAGE_PIXELS = 16_000_000
MAX_ATTACHMENT_NAME_LEN = 120
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_IMAGE_EXTENSIONS = {"image/png": ".png", "image/jpeg": ".jpg", "image/webp": ".webp"}
_IMAGE_FORMATS = {"image/png": "PNG", "image/jpeg": "JPEG", "image/webp": "WEBP"}
_ALLOWED_IMAGE_MIMES = frozenset(_IMAGE_EXTENSIONS)
_ATTACHMENT_KEYS = frozenset({"sha256", "mime", "size", "width", "height", "name", "alt"})
_JPEG_SOF_MARKERS = frozenset({0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7, 0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF})
_PIL_LOCK = threading.Lock()
Reencoder = Callable[[bytes, str], tuple[bytes, int, int]]


def record_artifact(s: Session, session_id: str, sha: str) -> None:
    """Code-only: note an artifact this session produced, so read_artifact can scope to it (G82).
    `remember` coerces `kind`, and the state block never renders 'artifacts', so a model cannot
    write this key or read another session's SHAs out of it."""
    if not _SHA256.match(sha or ""):
        return
    row = s.get(AgentSession, session_id)
    if row is None:
        return
    memory = dict(row.memory or {})
    refs = [*memory.get("artifacts", []), sha][-MEMORY_CAP:]
    memory["artifacts"] = list(dict.fromkeys(refs))
    row.memory = memory


def mark_waiting(s: Session, session_id: str, run_ids: list[str]) -> None:
    """Code-only: the background tool runs this session is now waiting on, so the worker can wake it (zero DB migrations)."""
    row = s.get(AgentSession, session_id)
    if row is None:
        return
    memory = dict(row.memory or {})
    current = [r for r in memory.get("waiting_on", []) if isinstance(r, str)]
    memory["waiting_on"] = list(dict.fromkeys([*current, *(r for r in run_ids if r)]))[-MEMORY_CAP:]
    row.memory = memory


def consume_completed_wait_runs(s: Session, session_id: str) -> list[str]:
    """Read and clear `memory['completed_wait_runs']` when a turn wakes after awaited tool runs."""
    row = s.get(AgentSession, session_id)
    if row is None or not isinstance(row.memory, dict):
        return []
    raw = [r for r in row.memory.get("completed_wait_runs", []) if isinstance(r, str) and r]
    if not raw:
        return []
    mem = dict(row.memory)
    mem["completed_wait_runs"] = []
    row.memory = mem
    return list(dict.fromkeys(raw))[-8:]


def _message_artifact_shas(s: Session, session_id: str) -> set[str]:
    found: set[str] = set()
    for attachments in s.scalars(select(AgentMessage.attachments).where(AgentMessage.session_id == session_id)).all():
        if not isinstance(attachments, list):
            continue
        for item in attachments:
            sha = item.get("sha256") if isinstance(item, dict) else None
            if isinstance(sha, str) and _SHA256.match(sha):
                found.add(sha)
    return found


def artifact_allowed(core: Core, actor: Actor, session_id: str, ref: str) -> bool:
    """True only for a well-formed SHA recorded in this session's memory or message attachments."""
    if not _SHA256.match(ref or ""):
        return False
    with core.db.session() as s:
        row = _mine(s, actor, session_id)
        if ref in (row.memory or {}).get("artifacts", []):
            return True
        return ref in _message_artifact_shas(s, session_id)


def image_extension(mime: str) -> str:
    ext = _IMAGE_EXTENSIONS.get(mime)
    if ext is None:
        raise Invalid("artifact is not a supported image", "unsupported_media")
    return ext


def sanitize_attachment_name(raw: str, mime: str = "image/png") -> str:
    """Return a safe display basename <= 120 chars with no path separators or control chars."""
    ext = _IMAGE_EXTENSIONS.get(mime, ".png")
    parts = [p for p in re.split(r"[/\\]+", str(raw or "")) if p]
    base = parts[-1] if parts else ""
    base = re.sub(r"[\x00-\x1f\x7f]+", "", base)
    base = re.sub(r"[^A-Za-z0-9._() -]", "_", base)
    base = re.sub(r"\.{2,}", ".", base)
    base = re.sub(r"\s+", " ", base).strip(" .")
    if not base:
        return f"image{ext}"
    if len(base) > MAX_ATTACHMENT_NAME_LEN:
        stem, suffix = os.path.splitext(base)
        if 0 < len(suffix) <= 10:
            base = stem[: MAX_ATTACHMENT_NAME_LEN - len(suffix)].rstrip(" .") + suffix
        else:
            base = base[:MAX_ATTACHMENT_NAME_LEN].rstrip(" .")
    return base or f"image{ext}"


def _check_dimensions(width: int, height: int) -> None:
    if width <= 0 or height <= 0:
        raise Invalid("corrupt or unreadable image", "invalid_image")
    if width * height > MAX_IMAGE_PIXELS:
        raise Invalid(f"image exceeds maximum resolution of {MAX_IMAGE_PIXELS} pixels", "image_too_large")


def _probe_png_size(raw: bytes) -> tuple[int, int] | None:
    if len(raw) >= 24 and raw[12:16] == b"IHDR":
        return struct.unpack(">II", raw[16:24])
    return None


def _probe_jpeg_size(raw: bytes) -> tuple[int, int] | None:
    pos, n = 2, len(raw)
    while pos < n:
        if raw[pos] != 0xFF:
            return None
        while pos < n and raw[pos] == 0xFF:
            pos += 1
        if pos >= n:
            return None
        marker = raw[pos]
        pos += 1
        if marker in (0xD8, 0xD9, 0x01) or 0xD0 <= marker <= 0xD7:
            continue
        if pos + 2 > n:
            return None
        seg_len = int.from_bytes(raw[pos : pos + 2], "big")
        if seg_len < 2 or pos + seg_len > n:
            return None
        if marker in _JPEG_SOF_MARKERS:
            if pos + 7 > n:
                return None
            height, width = struct.unpack(">HH", raw[pos + 3 : pos + 7])
            return width, height
        pos += seg_len
    return None


def _probe_webp_size(raw: bytes) -> tuple[int, int] | None:
    if len(raw) < 16:
        return None
    chunk = raw[12:16]
    if chunk == b"VP8X" and len(raw) >= 30:
        return 1 + int.from_bytes(raw[24:27], "little"), 1 + int.from_bytes(raw[27:30], "little")
    if chunk == b"VP8L" and len(raw) >= 25 and raw[20] == 0x2F:
        bits = int.from_bytes(raw[21:25], "little")
        return 1 + (bits & 0x3FFF), 1 + ((bits >> 14) & 0x3FFF)
    if chunk == b"VP8 " and len(raw) >= 30 and raw[23:26] == b"\x9d\x01\x2a":
        return int.from_bytes(raw[26:28], "little") & 0x3FFF, int.from_bytes(raw[28:30], "little") & 0x3FFF
    return None


def _probe_image_dimensions(raw: bytes, mime: str) -> tuple[int, int] | None:
    if mime == "image/png":
        return _probe_png_size(raw)
    if mime == "image/jpeg":
        return _probe_jpeg_size(raw)
    if mime == "image/webp":
        return _probe_webp_size(raw)
    return None


def _pillow_reencode(raw: bytes, mime: str) -> tuple[bytes, int, int]:
    """Decode strictly as PNG/JPEG/WEBP and re-encode from raw pixels, stripping metadata and polyglots."""
    try:
        from PIL import Image
    except ImportError:
        raise Invalid("image sanitization (Pillow) is not installed on this server", "cdr_unavailable") from None
    expected_fmt = _IMAGE_FORMATS[mime]
    with _PIL_LOCK, warnings.catch_warnings():
        warnings.simplefilter("error", Image.DecompressionBombWarning)
        prev_max = Image.MAX_IMAGE_PIXELS
        Image.MAX_IMAGE_PIXELS = MAX_IMAGE_PIXELS
        try:
            with Image.open(io.BytesIO(raw), formats=["PNG", "JPEG", "WEBP"]) as img:
                if (img.format or "").upper() != expected_fmt:
                    raise Invalid("image content does not match its signature", "unsupported_media")
                _check_dimensions(img.width, img.height)
                img.load()
                has_alpha = img.mode in ("RGBA", "LA") or (img.mode == "P" and "transparency" in img.info)
                target_mode = "RGB" if expected_fmt == "JPEG" else ("RGBA" if has_alpha else "RGB")
                converted = img if img.mode == target_mode else img.convert(target_mode)
                clean = Image.frombytes(target_mode, converted.size, converted.tobytes())
                buf = io.BytesIO()
                save_kw = {"quality": 92, "optimize": True} if expected_fmt == "JPEG" else (
                    {"quality": 90} if expected_fmt == "WEBP" else {}
                )
                clean.save(buf, format=expected_fmt, **save_kw)
                return buf.getvalue(), clean.width, clean.height
        except (Image.DecompressionBombWarning, Image.DecompressionBombError):
            raise Invalid(f"image exceeds maximum resolution of {MAX_IMAGE_PIXELS} pixels", "image_too_large") from None
        except Invalid:
            raise
        except (SyntaxError, OSError, ValueError):
            raise Invalid("corrupt or unsupported image", "unsupported_media") from None
        finally:
            Image.MAX_IMAGE_PIXELS = prev_max


def sanitize_image(raw: bytes, *, reencoder: Reencoder | None = None) -> tuple[bytes, str, int, int]:
    """CDR check: magic-byte allowlist, 5 MB & 16 MP caps, and pixel re-encoding."""
    if not raw:
        raise Invalid("uploaded image is empty", "invalid_image")
    if len(raw) > MAX_UPLOAD_BYTES:
        raise Invalid(f"image exceeds {MAX_UPLOAD_BYTES // (1024 * 1024)} MB limit", "image_too_large")
    mime = _sniff_image_mime(raw)
    if mime is None:
        raise Invalid("only PNG, JPEG, and WebP images are supported", "unsupported_media")
    dims = _probe_image_dimensions(raw, mime)
    if dims is not None:
        _check_dimensions(*dims)
    clean, width, height = (reencoder or _pillow_reencode)(raw, mime)
    _check_dimensions(width, height)
    if not clean or _sniff_image_mime(clean) != mime:
        raise Invalid("sanitized image failed verification", "unsupported_media")
    return clean, mime, width, height


def upload_attachment(
    core: Core,
    actor: Actor,
    session_id: str,
    raw: bytes,
    filename: str = "",
    *,
    reencoder: Reencoder | None = None,
) -> dict[str, object]:
    """Authorize session access, run image CDR, store content-addressed, and return metadata."""
    with core.db.session() as s:
        require_writable_session(s, actor, session_id)
    clean, mime, width, height = sanitize_image(raw, reencoder=reencoder)
    safe_name = sanitize_attachment_name(filename, mime)
    sha = core.files.put(clean)
    with core.db.session() as s:
        row = require_writable_session(s, actor, session_id, lock=True)
        record_artifact(s, session_id, sha)
        audit.record(
            core, s, actor, "agent.attachment_uploaded", row.lab_id,
            session=session_id, sha=sha, mime=mime, size=len(clean),
        )
    return {"sha256": sha, "mime": mime, "size": len(clean), "width": width, "height": height, "name": safe_name}


def _validate_attachment_item(core: Core, allowed_shas: set[str], item: object) -> dict[str, object]:
    if not isinstance(item, dict) or not set(item).issubset(_ATTACHMENT_KEYS):
        raise Invalid("invalid attachment metadata", "invalid_attachment")
    sha = item.get("sha256")
    if not isinstance(sha, str) or not _SHA256.match(sha) or sha not in allowed_shas:
        raise NotFound("no such artifact")
    mime = item.get("mime")
    if not isinstance(mime, str) or mime not in _ALLOWED_IMAGE_MIMES:
        raise Invalid("only PNG, JPEG, and WebP images are supported", "unsupported_media")
    width, height, size = item.get("width"), item.get("height"), item.get("size")
    if not all(isinstance(v, int) and not isinstance(v, bool) for v in (width, height, size)) or size <= 0:
        raise Invalid("invalid attachment dimensions or size", "invalid_attachment")
    _check_dimensions(width, height)
    try:
        blob = core.files.read(sha)
    except FileNotFoundError:
        raise NotFound("no such artifact") from None
    except Tampered:
        raise Conflict("artifact failed integrity verification", "tampered") from None
    if _sniff_image_mime(blob) != mime:
        raise Invalid("artifact is not a supported image", "unsupported_media")
    probed = _probe_image_dimensions(blob, mime)
    if probed is None:
        raise Invalid("corrupt or unreadable image", "invalid_image")
    real_w, real_h = probed
    _check_dimensions(real_w, real_h)
    alt = str(item.get("alt") or "").strip()[:300]
    return {
        "sha256": sha,
        "mime": mime,
        "size": len(blob),
        "width": real_w,
        "height": real_h,
        "name": sanitize_attachment_name(str(item.get("name") or ""), mime),
        "alt": alt,
    }


def _validate_attachments(
    core: Core,
    s: Session,
    row: AgentSession,
    raw_attachments: list[dict] | None,
) -> list[dict[str, object]]:
    if not raw_attachments:
        return []
    if len(raw_attachments) > MAX_ATTACHMENTS_PER_MESSAGE:
        raise Invalid(f"at most {MAX_ATTACHMENTS_PER_MESSAGE} attachments per message", "too_many_attachments")
    allowed_shas = set((row.memory or {}).get("artifacts", [])) | _message_artifact_shas(s, row.id)
    return [_validate_attachment_item(core, allowed_shas, item) for item in raw_attachments]


def _sniff_image_mime(raw: bytes) -> str | None:
    if raw.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if raw.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if len(raw) >= 12 and raw[:4] == b"RIFF" and raw[8:12] == b"WEBP":
        return "image/webp"
    return None


def read_image_artifact(core: Core, actor: Actor, session_id: str, ref: str) -> tuple[bytes, str]:
    """Read an owner-scoped image artifact, strictly whitelisting PNG/JPEG/WebP by magic bytes."""
    try:
        allowed = artifact_allowed(core, actor, session_id, ref)
    except NotFound:
        allowed = False
    if not allowed:
        raise NotFound("no such artifact")
    try:
        raw = core.files.read(ref)
    except FileNotFoundError:
        raise NotFound("no such artifact") from None
    except Tampered:
        raise Conflict("artifact failed integrity verification", "tampered") from None
    mime = _sniff_image_mime(raw)
    if mime is None:
        raise Invalid("artifact is not a supported image", "unsupported_media")
    return raw, mime


def _reject_json_constant(value: str) -> Any:
    raise ValueError(f"invalid JSON constant: {value}")


def _parse_envelope(raw: bytes) -> dict[str, Any]:
    if len(raw) > MAX_ENVELOPE_BYTES:
        raise Invalid(f"artifact exceeds {MAX_ENVELOPE_BYTES // (1024 * 1024)} MB limit", "artifact_too_large")
    if _sniff_image_mime(raw) is not None:
        raise Invalid("artifact is not a JSON envelope", "unsupported_artifact")
    try:
        obj = json.loads(raw.decode("utf-8"), parse_constant=_reject_json_constant)
    except (UnicodeDecodeError, ValueError):
        raise Invalid("artifact is not a JSON envelope", "unsupported_artifact") from None
    if not isinstance(obj, dict) or type(obj.get("schema_version")) is not int or obj["schema_version"] != 1:
        raise Invalid("artifact is not a supported JSON envelope", "unsupported_artifact")
    return obj


def read_envelope_artifact(core: Core, actor: Actor, session_id: str, ref: str) -> dict[str, Any]:
    """Read an owner-scoped (including Q4 historical) schema_version=1 JSON envelope artifact."""
    if not _SHA256.match(ref or ""):
        raise NotFound("no such artifact")
    try:
        with core.db.session() as s:
            historical_session(s, actor, session_id)
        allowed = artifact_allowed(core, actor, session_id, ref)
    except NotFound:
        allowed = False
    if not allowed:
        raise NotFound("no such artifact")
    try:
        raw = core.files.read(ref)
    except FileNotFoundError:
        raise NotFound("no such artifact") from None
    except Tampered:
        raise Conflict("artifact failed integrity verification", "tampered") from None
    return _parse_envelope(raw)


def save_summary(
    s: Session,
    session_id: str,
    summary: str,
    *,
    compacted_before_id: int | None = None,
    compacted_delta: int = 0,
) -> None:
    """Code-only: persist rolling smart-compaction summary inside `session.memory` (zero DB migrations)."""
    row = s.get(AgentSession, session_id)
    if row is None:
        return
    memory = dict(row.memory or {})
    if summary.strip():
        memory["summary"] = summary.strip()[:1800]
    if compacted_before_id is not None:
        memory["compacted_before_id"] = max(int(memory.get("compacted_before_id") or 0), compacted_before_id)
    if compacted_delta > 0:
        memory["compacted_count"] = int(memory.get("compacted_count") or 0) + compacted_delta
    row.memory = memory


def remember(core: Core, actor: Actor, session_id: str, note: str, kind: str = "note") -> dict:
    """Write one line to the session's working memory (G81). It survives compaction and restarts."""
    kind = kind if kind in MEMORY_KINDS else "note"
    note = note.strip()[:500]
    if not note:
        raise Invalid("a memory note cannot be empty")
    with core.db.session() as s:
        row = require_writable_session(s, actor, session_id, lock=True)
        memory = dict(row.memory or {})
        items = [*memory.get(kind, []), note][-MEMORY_CAP:]
        memory[kind] = list(dict.fromkeys(items))               # no duplicates
        row.memory = memory
        return dict(memory)
