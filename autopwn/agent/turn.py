"""Pydantic AI v2 turn runner using `ProcessHistory` capability and zero private state mutations."""
from __future__ import annotations

import asyncio
import logging
from typing import Any

from pydantic_ai import Agent, RunContext
from pydantic_ai.agent import CallToolsNode, ModelRequestNode
from pydantic_ai.capabilities import ProcessHistory
from pydantic_ai.exceptions import (
    OutputRetriesExceeded,
    OutputTokenLimitExceeded,
    RunCancelled,
    UnexpectedModelBehavior,
    UsageLimitExceeded,
)
from pydantic_ai.messages import (
    ModelMessage,
    ModelRequest,
    ToolCallPart,
    ToolReturnPart,
)
from pydantic_ai.usage import UsageLimits
from pydantic_graph import End

from ..domain.agent_plan import from_dict_plan, mode_of
from ..llm import Message, estimate_tokens
from ..llm.failover import OnRetry
from ..services import compaction
from ..services.core import Core
from ..services.errors import ServiceError
from ..services.llm_gateway import BudgetUsedUp, LlmGateway
from ..toolkit import specs
from . import context
from . import deps as deps_mod
from .deps import AgentDeps
from .model import GatewayModel, from_autopwn_messages, model_supports_vision, to_autopwn_messages, tool_args_dict
from .toolset import AutoPwnToolset

log = logging.getLogger(__name__)
_OUTPUT_LIMIT_NOTE = (
    "The model reached its output limit before returning a reply. "
    "Try continuing or using a shorter request."
)


async def _prepare_history(ctx: RunContext[AgentDeps], messages: list[ModelMessage]) -> list[ModelMessage]:
    """`ProcessHistory` capability hook: reload state, enforce limits/access, compact & slide images."""
    deps = ctx.deps
    loaded = await asyncio.to_thread(deps_mod.load_session, deps.core, deps.session_id)
    if loaded is None:
        deps.pending_stop_status = "idle"
        deps.status_already_set = True
        ctx.cancel()
        return messages
    actor, session, active = loaded
    if session.status != "running":
        deps.pending_stop_status = session.status
        deps.status_already_set = True
        ctx.cancel()
        return messages

    deps.actor, deps.session, deps.active_user = actor, session, active
    plan = from_dict_plan(session.plan)
    mode = mode_of(plan, session.approved_rev)
    task_id = plan.current.id if plan and plan.current else None
    task_changed = task_id != deps.last_task
    if task_changed:
        deps.steps, deps.last_task = 0, task_id
    deps.plan, deps.mode = plan, mode

    if reason := await asyncio.to_thread(deps_mod.check_access, deps.core, actor, session.lab_id, active):
        deps.pending_stop_status = "paused"
        deps.pending_pause_reason = reason
        ctx.cancel()
        return messages
    if deps.calls >= deps.max_calls or deps.steps >= deps.max_steps:
        deps.pending_stop_status = "paused"
        deps.pending_pause_reason = "reached this turn's limit; press Continue"
        ctx.cancel()
        return messages

    limit = await asyncio.to_thread(deps_mod.token_budget, deps.core, actor, session)
    budget = await asyncio.to_thread(
        deps_mod.budget_snapshot, deps.gw, session.lab_id, actor.id,
        limit, deps.max_calls - deps.calls, deps.max_steps - deps.steps,
    )
    if budget.tokens_left == 0:
        deps.pending_stop_status = "paused"
        deps.pending_pause_reason = "the token budget is used up"
        ctx.cancel()
        return messages

    deps.allowed_caps = await asyncio.to_thread(deps_mod.load_allowed_caps, deps.core, actor, session.lab_id)
    if not deps.activated_tools:
        deps.activated_tools = deps_mod.load_activated_tools(session)
    model_id = deps.gw.model_for(deps_mod.ROLE[mode], session.model_id)
    deps.model_id = model_id
    deps.vision_enabled = model_supports_vision(deps, model_id)

    visible_msgs = context.apply_visual_window(list(messages))
    ap_msgs = to_autopwn_messages(visible_msgs, "", allow_images=deps.vision_enabled)
    deps.system_prompt_text = await asyncio.to_thread(
        context.build_system_prompt,
        deps.core, actor, session, budget, ap_msgs,
        allowed_caps=deps.allowed_caps, activated=tuple(deps.activated_tools),
    )

    cur_tools = specs(mode, deps.task_tools(), activated=tuple(deps.activated_tools), allowed_caps=deps.allowed_caps)
    max_win = compaction.window_budget_tokens(deps.gw.context_of(model_id))
    sys_tokens = estimate_tokens([Message("system", deps.system_prompt_text)], cur_tools)
    existing = str((session.memory or {}).get("summary") or "")
    res = await asyncio.to_thread(
        compaction.compact_window,
        ap_msgs,
        max_tokens=max_win,
        system_tokens=sys_tokens,
        existing_summary=existing,
        summarizer=deps_mod.make_summarizer(deps, budget),
        force_rollup=task_changed and deps.calls > 0,
    )
    if res.dropped_count > 0 and res.summary:
        before_id = _compacted_before_id(deps.window_message_ids, res.dropped_count)
        await asyncio.to_thread(
            deps_mod.save_compaction,
            deps.core, deps.session_id, res.summary, res.dropped_count,
            compacted_before_id=before_id, owner_id=actor.id, lab_id=session.lab_id,
        )
    if res.tier > 0:
        return from_autopwn_messages(res.messages)
    return visible_msgs


def _compacted_before_id(window_ids: list[int], dropped_count: int) -> int | None:
    if not window_ids or dropped_count <= 0:
        return None
    # Index 0 is protected by compaction; advance watermark safely across dropped interior IDs.
    idx = min(len(window_ids) - 1, dropped_count)
    return window_ids[idx]


async def _handle_stop(deps: AgentDeps) -> str | None:
    if deps.pending_stop_status is None:
        return None
    assert deps.actor is not None
    if deps.pending_stop_status == "paused" and deps.pending_pause_reason:
        return await asyncio.to_thread(deps_mod.pause, deps.core, deps.actor, deps.session_id, deps.pending_pause_reason)
    if deps.pending_stop_status == "waiting_user" and not deps.status_already_set:
        return await asyncio.to_thread(deps_mod.wait_user, deps.core, deps.actor, deps.session_id)
    return deps.pending_stop_status


async def _handle_unoffered_batch(
    deps: AgentDeps,
    toolset: AutoPwnToolset,
    node: CallToolsNode,
) -> list[ToolReturnPart]:
    """Execute a mixed/unoffered tool call batch through `toolset` preserving `BinaryImage` returns."""
    returns: list[ToolReturnPart] = []
    for part in node.model_response.parts:
        if isinstance(part, ToolCallPart):
            args = tool_args_dict(part.args)
            if part.tool_name == "tool_status":
                res = await toolset._call_tool_status(deps, args)
            else:
                res = await toolset.call_locked(deps, part.tool_name, args)
            if isinstance(res, str):
                content: Any = res
            else:
                ret_val = getattr(res, "return_value", None)
                extra = getattr(res, "content", None)
                if extra:
                    content = [ret_val, *extra] if ret_val is not None else list(extra)
                else:
                    content = ret_val if ret_val is not None else str(res)
            returns.append(ToolReturnPart(
                tool_name=part.tool_name,
                content=content,
                tool_call_id=part.tool_call_id,
            ))
    return returns


async def _run_segment(
    agent: Agent[AgentDeps, str],
    deps: AgentDeps,
    toolset: AutoPwnToolset,
    history: list[ModelMessage],
    limits: UsageLimits,
) -> tuple[str | None, list[ModelMessage] | None]:
    """Run one `agent.iter` segment; returns `(stop_status, None)` or `(None, continuation_history)`."""
    async with agent.iter(user_prompt=None, message_history=history, deps=deps, usage_limits=limits) as agent_run:
        node = agent_run.next_node
        while not isinstance(node, End):
            if isinstance(node, ModelRequestNode):
                node = await agent_run.next(node)
            elif isinstance(node, CallToolsNode):
                deps.recent_failures = await asyncio.to_thread(deps_mod.recent_failures, deps.core, deps.session_id)
                cur_task = deps.plan.current.id if deps.plan and deps.plan.current else None
                deps.recent_completed = await asyncio.to_thread(
                    deps_mod.recent_completed, deps.core, deps.session_id, cur_task,
                )
                offered_names = deps.offered_tool_names or {
                    s.name for s in specs(
                        deps.mode, deps.task_tools(),
                        activated=tuple(deps.activated_tools), allowed_caps=deps.allowed_caps,
                    )
                }
                called_names = [p.tool_name for p in node.model_response.parts if isinstance(p, ToolCallPart)]
                if any(n not in offered_names for n in called_names):
                    returns = await _handle_unoffered_batch(deps, toolset, node)
                    if stopped := await _handle_stop(deps):
                        return stopped, None
                    return None, [*agent_run.all_messages(), ModelRequest(parts=returns)]
                node = await agent_run.next(node)
                if stopped := await _handle_stop(deps):
                    return stopped, None
            else:
                node = await agent_run.next(node)
    return None, None


async def run_turn(
    core: Core,
    gw: LlmGateway,
    session_id: str,
    *,
    provider: Any = None,
    max_calls: int = deps_mod.MAX_CALLS,
    max_steps: int = deps_mod.MAX_STEPS_PER_TASK,
    max_tokens: int | None = deps_mod.MAX_TOKENS,
    on_retry: OnRetry | None = None,
) -> str:
    """Drive one AutoPwn agent turn via `pydantic_ai` v2 `ProcessHistory` + `Agent.iter`."""
    loaded = await asyncio.to_thread(deps_mod.load_session, core, session_id)
    if loaded is None:
        return "idle"
    actor, session, active = loaded
    if session.status != "running":
        return session.status
    plan = from_dict_plan(session.plan)
    mode = mode_of(plan, session.approved_rev)
    window, window_ids = await asyncio.to_thread(deps_mod.start_window, core, session_id, mode, plan, with_ids=True)
    history = from_autopwn_messages(window)

    deps = AgentDeps(
        core=core, gw=gw, session_id=session_id, provider=provider,
        actor=actor, session=session, plan=plan, mode=mode, active_user=active,
        activated_tools=deps_mod.load_activated_tools(session),
        max_calls=max_calls, max_steps=max_steps, max_tokens=max_tokens,
        window_message_ids=window_ids,
    )
    toolset = AutoPwnToolset()
    agent = Agent(
        model=GatewayModel(deps, on_retry=on_retry),
        deps_type=AgentDeps,
        toolsets=[toolset],
        capabilities=[ProcessHistory(_prepare_history)],
        retries=0,
    )

    try:
        while True:
            remaining = max(1, max_calls - deps.calls + 2)
            limits = UsageLimits(request_limit=remaining)
            try:
                stopped, next_history = await _run_segment(agent, deps, toolset, history, limits)
            except RunCancelled:
                if stopped := await _handle_stop(deps):
                    return stopped
                return "idle"
            except BudgetUsedUp:
                assert deps.actor is not None
                return await asyncio.to_thread(
                    deps_mod.pause, core, deps.actor, session_id, "the token budget is used up",
                )
            except UsageLimitExceeded:
                assert deps.actor is not None
                return await asyncio.to_thread(
                    deps_mod.pause, core, deps.actor, session_id, "reached this turn's limit; press Continue",
                )
            except UnexpectedModelBehavior as e:
                assert deps.actor is not None
                log.warning("agent turn ended with %s for session %s", type(e).__name__, session_id)
                note = (
                    _OUTPUT_LIMIT_NOTE
                    if isinstance(e, (OutputTokenLimitExceeded, OutputRetriesExceeded))
                    else "The model did not return a usable reply. Try continuing or using a shorter request."
                )
                return await asyncio.to_thread(deps_mod.wait_with_note, core, deps.actor, session_id, note)
            except ServiceError as e:
                assert deps.actor is not None
                return await asyncio.to_thread(deps_mod.error_status, core, deps.actor, session_id, str(e))
            if stopped is not None:
                return stopped
            if next_history is None:
                break
            history = next_history
    finally:
        if deps.active_reservation_id is not None:
            rid = deps.active_reservation_id
            deps.active_reservation_id = None
            await asyncio.shield(asyncio.to_thread(gw.release, rid))

    assert deps.actor is not None
    return await asyncio.to_thread(deps_mod.wait_user, core, deps.actor, session_id)
