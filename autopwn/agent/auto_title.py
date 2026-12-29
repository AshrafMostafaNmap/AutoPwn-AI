"""Smart English auto-title generator for agent sessions (runs strictly inside `agent`).

Runs only when the session is cleanly `waiting_user` with no pending `waiting_on` runs, once a
plan exists OR at least 3 usable user/assistant messages exist. Never overwrites manual renames
(`memory["title_auto_done"] == True`) and always redacts using the real session `VaultStore`.
"""
from __future__ import annotations

import logging
from typing import Any

from sqlalchemy import select

from ..db.tables import AgentMessage, AgentSession
from ..domain.redaction import Redactor
from ..domain.vault import Vault
from ..llm import Message
from ..services import agent_sessions
from ..services.core import Core
from ..services.llm_gateway import gateway_for
from ..services.vault_store import VaultStore

log = logging.getLogger(__name__)
MIN_MESSAGES = 3
MAX_SNIPPET_CHARS = 600
_TITLE_SYSTEM = (
    "Generate a short, specific English title (3 to 6 words) summarizing this authorized security "
    "assessment session. Return ONLY the plain title text — no quotes, no markdown, no emojis, "
    "no trailing punctuation. Never include secrets, tokens, or credentials. Always write English."
)


def _load_vault(core: Core, session_id: str) -> Vault:
    try:
        return VaultStore.from_core(core).load(session_id)
    except Exception:
        log.warning("auto-title failed loading vault for session %s; using pattern redaction", session_id, exc_info=True)
        return Vault()


def _load_context(core: Core, session_id: str) -> tuple[str, str, str, str, list[str]] | None:
    with core.db.session() as s:
        row = s.get(AgentSession, session_id)
        if row is None:
            return None
        mem = row.memory or {}
        if mem.get("title_auto_done") or row.status != "waiting_user" or mem.get("waiting_on"):
            return None
        rows = list(s.scalars(
            select(AgentMessage)
            .where(AgentMessage.session_id == session_id, AgentMessage.role.in_(("user", "assistant")))
            .order_by(AgentMessage.id)
            .limit(8)
        ))
        has_plan = bool(row.plan and isinstance(row.plan, dict) and row.plan.get("goal"))
        usable = [m for m in rows if (m.content or "").strip() and not m.content.startswith("[runtime]")]
        if not has_plan and len(usable) < MIN_MESSAGES:
            return None
        lab_id, owner_id, model_id, title = row.lab_id, row.owner_id, row.model_id, row.title
        plan_goal = str(row.plan.get("goal", "")) if has_plan else ""
        snippets = [(m.role, m.content) for m in usable[:6]]
    red = Redactor(_load_vault(core, session_id))
    lines = [f"{role}: {red.scrub(content)[:MAX_SNIPPET_CHARS]}" for role, content in snippets]
    if plan_goal:
        lines.append(f"plan goal: {red.scrub(plan_goal)[:240]}")
    return lab_id, owner_id, model_id, title, lines


def maybe_title_session(core: Core, session_id: str, *, gateway: Any = None) -> str | None:
    """Generate and persist a concise English session title once context is clear. Best-effort."""
    try:
        loaded = _load_context(core, session_id)
        if loaded is None:
            return None
        lab_id, owner_id, model_id, _old_title, lines = loaded
        if not lines:
            return None
        gw = gateway or gateway_for(core)
        chosen = gw.model_for("agent_fast", chosen=model_id)
        reply, _ = gw.complete(
            lab_id=lab_id,
            user_id=owner_id,
            model_id=chosen,
            kind="session_title",
            messages=[
                Message("system", _TITLE_SYSTEM),
                Message("user", "Conversation excerpt:\n" + "\n".join(lines)),
            ],
            max_tokens=None,
        )
        return agent_sessions.set_auto_title(core, session_id, reply.content, owner_id=owner_id, lab_id=lab_id)
    except Exception:
        log.warning("auto-title skipped for session %s", session_id, exc_info=True)
        try:
            agent_sessions.note_auto_title_attempt(core, session_id)
        except Exception:
            pass
        return None
