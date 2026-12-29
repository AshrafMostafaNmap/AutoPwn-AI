"""Model-aware 3-tier Smart Context Compaction for long agent sessions (U1.3, zero DB migrations).

Zero `litellm` imports so both `autopwn.api` and `autopwn.agent` can share telemetry and
deterministic compaction without violating `.importlinter` contracts. Semantic LLM distillation
is injected as an optional callback by `autopwn.agent.turn`.
"""
from __future__ import annotations

import logging
import re
from collections.abc import Callable
from dataclasses import dataclass

from sqlalchemy import select

from ..db.tables import AgentMessage
from ..llm import Message, estimate_tokens
from . import agent_sessions, audit, events
from .core import Actor, Core

log = logging.getLogger(__name__)
MIN_ROLLUP_MESSAGES = 4

DEFAULT_CONTEXT = 32_000
MIN_WINDOW_TOKENS = 8_000
MAX_WINDOW_TOKENS = 96_000
COMPACT_TOOL_CHARS = 360
MAX_SUMMARY_CHARS = 1800
KEEP_RECENT_ON_MANUAL = 6
_SHA_RX = re.compile(r"\b[0-9a-f]{64}\b")
_TOOL_WRAP_START_RX = re.compile(r"<<<TOOL_OUTPUT\b[^>]*>>>\s*", re.IGNORECASE)
_TOOL_WRAP_END_RX = re.compile(r"\s*<<<END_TOOL_OUTPUT\b[^>]*>>>", re.IGNORECASE)
_DIGEST_NOISE = ("no such tool run", "has used its", '"code": "not_found"')

Summarizer = Callable[[str, list[Message]], str]


@dataclass(frozen=True)
class CompactionResult:
    messages: list[Message]
    summary: str
    dropped_count: int
    tier: int                           # 0=none, 1=soft tool trim, 2=semantic LLM roll-up, 3=deterministic roll-up


def window_budget_tokens(model_context: int | None) -> int:
    """Compute safe conversation token budget from the selected model's context size."""
    ctx = model_context if (model_context and model_context > 0) else DEFAULT_CONTEXT
    return max(MIN_WINDOW_TOKENS, min(int(ctx * 0.65), MAX_WINDOW_TOKENS))


def group_atomic_units(messages: list[Message]) -> list[list[Message]]:
    """Group `[assistant(tool_calls), tool_1..k]` into indivisible units so compaction never orphans a tool_call_id."""
    units: list[list[Message]] = []
    i = 0
    while i < len(messages):
        msg = messages[i]
        if msg.role == "assistant" and msg.tool_calls:
            group = [msg]
            i += 1
            while i < len(messages) and messages[i].role == "tool":
                group.append(messages[i])
                i += 1
            units.append(group)
        else:
            units.append([msg])
            i += 1
    return units


def _trim_tool_message(msg: Message, limit: int = COMPACT_TOOL_CHARS) -> Message:
    if msg.role != "tool" or len(msg.content) <= limit:
        return msg
    shas = _SHA_RX.findall(msg.content)
    ref_note = f" [artifact: {shas[0]}]" if shas else ""
    return Message("tool", msg.content[:limit] + f"\n...[compacted]{ref_note}", tool_call_id=msg.tool_call_id)


def _trim_unit_tools(unit: list[Message], limit: int = COMPACT_TOOL_CHARS) -> list[Message]:
    return [_trim_tool_message(m, limit) for m in unit]


def _protected_indices(units: list[list[Message]]) -> set[int]:
    protected = {0, len(units) - 1}
    for idx in range(len(units) - 1, -1, -1):
        if units[idx][0].role == "user":
            protected.add(idx)
            break
    return protected


def _strip_tool_envelope(text: str) -> str:
    cleaned = _TOOL_WRAP_START_RX.sub("", text)
    return _TOOL_WRAP_END_RX.sub("", cleaned).strip()


def _digest_line(msg: Message) -> str:
    text = " ".join((msg.content or "").split())
    if not text:
        if msg.tool_calls:
            names = ", ".join(c.name for c in msg.tool_calls[:4])
            return f"- [tools] called {names}"
        return ""
    if msg.role == "user":
        return f"- [operator] {text[:160]}"
    if msg.role == "assistant":
        return f"- [agent] {text[:160]}"
    low = text.lower()
    if any(tok in low for tok in _DIGEST_NOISE):
        return ""
    shas = _SHA_RX.findall(text)
    stripped = _strip_tool_envelope(text)
    if not stripped:
        return ""
    tail = f" (artifact {shas[0][:12]})" if shas else ""
    return f"- [result] {stripped[:120]}{tail}"


def deterministic_summary(existing: str, dropped: list[Message], *, max_chars: int = MAX_SUMMARY_CHARS) -> str:
    """Fold dropped messages into a compact, deduplicated bullet summary without calling an LLM."""
    lines = [ln for ln in (existing or "").splitlines() if ln.strip()]
    seen = set(lines)
    for msg in dropped:
        line = _digest_line(msg)
        if line and line not in seen:
            lines.append(line)
            seen.add(line)
    # Keep newest summary bullets within max_chars so recent discoveries survive long sessions.
    out: list[str] = []
    total = 0
    for line in reversed(lines):
        if total + len(line) + 1 > max_chars and out:
            break
        out.append(line)
        total += len(line) + 1
    return "\n".join(reversed(out))[:max_chars]


def _flatten(units: list[list[Message]], indices: list[int]) -> list[Message]:
    return [m for idx in indices for m in units[idx]]


def _summarize_dropped(existing: str, dropped: list[Message], summarizer: Summarizer | None) -> tuple[str, int]:
    if summarizer is not None:
        try:
            merged = (summarizer(existing, dropped) or "").strip()
            if merged:
                return merged[:MAX_SUMMARY_CHARS], 2
            log.warning("compaction tier-2 summarizer returned empty output; falling back to tier-3")
        except Exception as exc:
            log.warning("compaction tier-2 summarizer failed (%s: %s); falling back to tier-3", type(exc).__name__, exc)
    return deterministic_summary(existing, dropped), 3


def compact_window(
    messages: list[Message],
    *,
    max_tokens: int,
    system_tokens: int = 0,
    existing_summary: str = "",
    summarizer: Summarizer | None = None,
    force_rollup: bool = False,
) -> CompactionResult:
    """3-tier atomic-unit context compaction preserving goal, `/skill`, latest turn, and tool_call_id pairing."""
    if not messages:
        return CompactionResult([], existing_summary, 0, 0)
    units = group_atomic_units(messages)
    avail = max(1_500, max_tokens - max(0, system_tokens))
    soft_limit = int(avail * 0.65)
    hard_limit = int(avail * 0.80)
    cur_tokens = estimate_tokens(messages)
    if not force_rollup and cur_tokens <= soft_limit:
        return CompactionResult(list(messages), existing_summary, 0, 0)

    protected = _protected_indices(units)
    trimmed = [_trim_unit_tools(u) if idx not in protected else u for idx, u in enumerate(units)]
    flat_t1 = [m for u in trimmed for m in u]
    if not force_rollup and estimate_tokens(flat_t1) <= hard_limit:
        return CompactionResult(flat_t1, existing_summary, 0, 1)

    target = int(avail * 0.55) if force_rollup else soft_limit
    kept = list(range(len(trimmed)))
    dropped_msgs: list[Message] = []
    for idx in list(kept):
        if idx in protected:
            continue
        if not force_rollup and estimate_tokens(_flatten(trimmed, kept)) <= target:
            break
        kept.remove(idx)
        dropped_msgs.extend(trimmed[idx])
        if force_rollup and estimate_tokens(_flatten(trimmed, kept)) <= target and len(dropped_msgs) >= 2:
            break

    if not dropped_msgs or (not force_rollup and len(dropped_msgs) < MIN_ROLLUP_MESSAGES):
        return CompactionResult(flat_t1, existing_summary, 0, 1)
    summary, tier = _summarize_dropped(existing_summary, dropped_msgs, summarizer)
    return CompactionResult(_flatten(trimmed, kept), summary, len(dropped_msgs), tier)


def context_stats(
    memory: dict | None,
    messages: list[AgentMessage] | list[Message],
    *,
    model_context: int | None = None,
    system_chars: int = 3200,
) -> dict[str, int | bool]:
    """Compute live context window telemetry for UI Context bar and API responses."""
    mem = memory or {}
    limit = window_budget_tokens(model_context)
    compacted_before = int(mem.get("compacted_before_id") or 0)
    active_msgs: list[Message] = []
    for m in messages:
        if isinstance(m, Message):
            active_msgs.append(m)
        elif m.role in ("user", "assistant") and m.content and (m.id > compacted_before):
            active_msgs.append(Message(m.role, m.content))
    summary_text = str(mem.get("summary") or "")
    used = (system_chars + len(summary_text)) // 4 + estimate_tokens(active_msgs)
    pct = min(100, int(round((used / max(1, limit)) * 100)))
    return {
        "used_tokens": used,
        "limit_tokens": limit,
        "pct": pct,
        "has_summary": bool(summary_text.strip()),
        "compacted_messages": int(mem.get("compacted_count") or 0),
    }


def compact_session_now(core: Core, actor: Actor, session_id: str, *, model_context: int | None = None) -> dict[str, int | bool]:
    """On-demand deterministic compaction for `POST /api/agent/sessions/{id}/compact` and `/compact`."""
    with core.db.session() as s:
        row = agent_sessions.require_writable_session(s, actor, session_id, lock=True)
        mem = dict(row.memory or {})
        before_id = int(mem.get("compacted_before_id") or 0)
        rows = list(s.scalars(
            select(AgentMessage)
            .where(AgentMessage.session_id == session_id, AgentMessage.id > before_id,
                   AgentMessage.role.in_(("user", "assistant")))
            .order_by(AgentMessage.id.asc()),
        ).all())
        fold = rows[:-KEEP_RECENT_ON_MANUAL] if len(rows) > KEEP_RECENT_ON_MANUAL else []
        if fold:
            dropped = [Message(r.role, r.content) for r in fold if r.content]
            next_summary = deterministic_summary(str(mem.get("summary") or ""), dropped)
            agent_sessions.save_summary(
                s, session_id, next_summary,
                compacted_before_id=fold[-1].id,
                compacted_delta=len(fold),
            )
            mem = dict(row.memory or {})
            audit.record(core, s, actor, "agent.session_compacted", row.lab_id, session=session_id, folded=len(fold))
        lab_id = row.lab_id
        folded = len(fold)
        remaining = rows[-KEEP_RECENT_ON_MANUAL:]
        stats = context_stats(mem, remaining, model_context=model_context)
    events.publish(core, lab_id, "session.compacted", owner=actor.id, session=session_id, folded=folded)
    events.publish(core, lab_id, "session.updated", owner=actor.id, session=session_id, status=row.status)
    return stats
