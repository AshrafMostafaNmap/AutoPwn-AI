"""The agent container's turn consumer (docs/architecture/04-agent.md section 4.5).

A Celery task is synchronous, so one turn runs per task with `asyncio.run`. A watcher coroutine
polls the session's status and turn generation, cancelling the turn immediately on Stop or when a
newer message supersedes it (G79). Token reservations release under `asyncio.shield`.
"""
from __future__ import annotations

import asyncio
import logging
from contextlib import suppress

from ..llm import LLMError
from ..services.core import Core
from ..services.llm_gateway import gateway_for
from . import auto_title, deps
from . import turn as turn_mod

log = logging.getLogger(__name__)
WATCH_EVERY = 1.0


def run_turn(core: Core, session_id: str) -> str:
    return asyncio.run(_with_watcher(core, session_id))


def _turn_gen(core: Core, session_id: str) -> int:
    from ..db.tables import AgentSession
    with core.db.session() as s:
        row = s.get(AgentSession, session_id)
        return int((row.memory or {}).get("turn_gen", 0)) if row else 0


def _make_retry_notifier(session_id: str):
    """Build a non-blocking retry hook for `runner.run_turn`; `GatewayModel` emits live `message.delta`."""
    def _on_retry(model_id: str, attempt: int, max_retries: int, delay: float, err: LLMError) -> None:
        log.info(
            "session %s LLM retry %d/%d for %s in %.0fs (%s)",
            session_id, attempt, max_retries, model_id, delay, str(err)[:160],
        )
    return _on_retry


async def _with_watcher(core: Core, session_id: str) -> str:
    gen = await asyncio.to_thread(_turn_gen, core, session_id)
    reason_box: list[str] = []
    turn = asyncio.ensure_future(
        turn_mod.run_turn(
            core,
            gateway_for(core),
            session_id,
            max_calls=deps.MAX_CALLS,
            max_steps=deps.MAX_STEPS_PER_TASK,
            max_tokens=deps.MAX_TOKENS,
            on_retry=_make_retry_notifier(session_id),
        )
    )
    watcher = asyncio.ensure_future(_watch(core, session_id, turn, gen, reason_box))
    try:
        result = await turn
        if result == "waiting_user":
            try:
                await asyncio.to_thread(auto_title.maybe_title_session, core, session_id)
            except Exception:
                log.warning("auto_title failed for %s", session_id, exc_info=True)
        return result
    except asyncio.CancelledError:
        if reason_box and reason_box[0] == "superseded":
            log.info("agent turn superseded for %s (gen=%d)", session_id, gen)
        else:
            log.info("agent turn cancelled for %s (gen=%d)", session_id, gen)
        return "idle"
    except Exception:
        log.exception("agent turn crashed for %s", session_id)
        await asyncio.to_thread(_mark_error, core, session_id)
        return "error"
    finally:
        watcher.cancel()
        with suppress(asyncio.CancelledError):
            await watcher


def _mark_error(core: Core, session_id: str) -> None:
    """Move a crashed turn's session off 'running' to 'error', so the operator can press Continue."""
    from ..db.tables import AgentSession
    from ..services import agent_sessions
    with core.db.session() as s:
        row = s.get(AgentSession, session_id)
        if row is None or row.status != "running":
            return
        owner_id, lab_id = row.owner_id, row.lab_id
        agent_sessions.post(
            s, session_id, "assistant",
            "_The turn ended unexpectedly. Press Continue to retry._",
            at=core.clock(),
        )
    agent_sessions.set_status(core, session_id, "error", owner_id=owner_id, lab_id=lab_id)


async def _watch(
    core: Core,
    session_id: str,
    turn: asyncio.Future,
    gen: int,
    reason_box: list[str] | None = None,
) -> None:
    """Cancel on Stop (status == 'idle') or superseding message (cur_gen != gen)."""
    from ..db.tables import AgentSession
    while not turn.done():
        await asyncio.sleep(WATCH_EVERY)

        def state() -> tuple[str, int]:
            with core.db.session() as s:
                row = s.get(AgentSession, session_id)
                if row is None:
                    return "idle", gen
                return row.status, int((row.memory or {}).get("turn_gen", 0))

        if turn.done():
            return
        try:
            status, cur_gen = await asyncio.to_thread(state)
        except Exception:
            log.warning("watcher poll failed for %s", session_id, exc_info=True)
            continue
        if cur_gen != gen:
            if reason_box is not None:
                reason_box.append("superseded")
            turn.cancel()
            return
        if status == "idle":
            if reason_box is not None:
                reason_box.append("stopped")
            turn.cancel()
            return
