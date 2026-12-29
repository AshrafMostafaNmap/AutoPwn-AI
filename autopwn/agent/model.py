"""Pydantic AI `Model` adapter over `LlmGateway` with multimodal `BinaryImage` & 60 ms SSE coalescing."""
from __future__ import annotations

import asyncio
import json
import logging
from collections.abc import Sequence
from contextlib import suppress
from typing import Any

from pydantic_ai.messages import (
    BinaryImage,
    ImageUrl,
    ModelMessage,
    ModelRequest,
    ModelResponse,
    ModelResponsePart,
    RetryPromptPart,
    TextPart,
    ToolCallPart,
    ToolReturnPart,
    UserPromptPart,
)
from pydantic_ai.models import Model, ModelRequestParameters, ModelSettings
from pydantic_ai.usage import RequestUsage

from ..llm import LLMError, Message, ToolCall, ToolSpec
from ..llm.config import redact_keys
from ..llm.failover import Failover, OnRetry
from ..llm.litellm_provider import (
    AUTH_MARKERS,
    DAILY_QUOTA,
    estimate_messages_tokens,
    supports_vision,
)
from ..llm.types import ImageAttachment
from ..services import events
from ..services.errors import ServiceError
from ..services.llm_gateway import LlmGateway, Spend
from . import deps as deps_mod
from .deps import AgentDeps

log = logging.getLogger(__name__)
DELTA_COALESCE_S = 0.06


def tool_args_dict(raw: Any) -> dict[str, Any]:
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str):
        try:
            parsed = json.loads(raw or "{}")
            return parsed if isinstance(parsed, dict) else {"_not_json": raw[:500]}
        except ValueError:
            return {"_not_json": raw[:500]}
    return {} if raw is None else {"_not_json": str(raw)[:500]}


def _user_part_to_message(part: UserPromptPart, *, allow_images: bool) -> Message:
    if isinstance(part.content, str):
        return Message("user", part.content)
    texts: list[str] = []
    images: list[ImageAttachment] = []
    for item in part.content:
        if isinstance(item, str):
            texts.append(item)
        elif isinstance(item, BinaryImage):
            if allow_images:
                images.append(ImageAttachment(
                    data=bytes(item.data),
                    media_type=item.media_type,
                    name=item.identifier or "",
                    detail="auto",
                ))
            else:
                texts.append(f"[image omitted: model does not support vision; artifact ref: {item.identifier or 'unknown'}]")
        elif isinstance(item, ImageUrl):
            # CVE-2026-25580: never fetch or forward untrusted external image URLs.
            texts.append("[external image URL blocked by security policy]")
        else:
            texts.append(str(item))
    return Message("user", "\n".join(t for t in texts if t), attachments=tuple(images))


def _request_to_messages(req: ModelRequest, *, allow_images: bool) -> list[Message]:
    out: list[Message] = []
    for part in req.parts:
        if isinstance(part, UserPromptPart):
            out.append(_user_part_to_message(part, allow_images=allow_images))
        elif isinstance(part, ToolReturnPart):
            content = (
                part.content if isinstance(part.content, str)
                else json.dumps(part.content, ensure_ascii=False, default=str)
            )
            out.append(Message("tool", content, tool_call_id=part.tool_call_id))
        elif isinstance(part, RetryPromptPart):
            text = part.model_response() if hasattr(part, "model_response") else str(part.content)
            if part.tool_name:
                out.append(Message("tool", text, tool_call_id=part.tool_call_id))
            else:
                out.append(Message("user", text))
    return out


def _response_to_message(resp: ModelResponse) -> Message:
    texts: list[str] = []
    calls: list[ToolCall] = []
    for part in resp.parts:
        if isinstance(part, TextPart) and part.content:
            texts.append(part.content)
        elif isinstance(part, ToolCallPart):
            calls.append(ToolCall(part.tool_call_id, part.tool_name, tool_args_dict(part.args)))
    return Message("assistant", "".join(texts), tuple(calls))


def to_autopwn_messages(
    messages: list[ModelMessage],
    system_text: str,
    *,
    allow_images: bool = True,
) -> list[Message]:
    """Convert Pydantic AI history to AutoPwn `Message`s preserving tool_call adjacency."""
    out: list[Message] = [Message("system", system_text)] if system_text else []
    for msg in messages:
        if isinstance(msg, ModelRequest):
            out.extend(_request_to_messages(msg, allow_images=allow_images))
        elif isinstance(msg, ModelResponse):
            out.append(_response_to_message(msg))
    return out


def from_autopwn_messages(messages: list[Message]) -> list[ModelMessage]:
    """Convert AutoPwn `Message`s back into Pydantic AI `ModelMessage` history."""
    out: list[ModelMessage] = []
    i = 0
    while i < len(messages):
        msg = messages[i]
        if msg.role == "user":
            if msg.attachments:
                items: list[Any] = [msg.content] if msg.content else []
                for att in msg.attachments:
                    items.append(BinaryImage(data=att.data, media_type=att.media_type, identifier=att.name or None))
                out.append(ModelRequest(parts=[UserPromptPart(content=items)]))
            else:
                out.append(ModelRequest(parts=[UserPromptPart(content=msg.content)]))
            i += 1
        elif msg.role == "assistant":
            parts: list[ModelResponsePart] = []
            if msg.content:
                parts.append(TextPart(content=msg.content))
            for call in msg.tool_calls:
                parts.append(ToolCallPart(tool_name=call.name, args=dict(call.arguments), tool_call_id=call.id))
            out.append(ModelResponse(parts=parts or [TextPart(content="")]))
            i += 1
            tool_parts: list[ToolReturnPart] = []
            call_names = {c.id: c.name for c in msg.tool_calls}
            while i < len(messages) and messages[i].role == "tool":
                tm = messages[i]
                tool_parts.append(ToolReturnPart(
                    tool_name=call_names.get(tm.tool_call_id, "tool"),
                    content=tm.content,
                    tool_call_id=tm.tool_call_id,
                ))
                i += 1
            if tool_parts:
                out.append(ModelRequest(parts=tool_parts))
        elif msg.role == "tool":
            out.append(ModelRequest(parts=[ToolReturnPart(
                tool_name="tool", content=msg.content, tool_call_id=msg.tool_call_id,
            )]))
            i += 1
        else:
            i += 1
    return out


def to_tool_specs(params: ModelRequestParameters) -> list[ToolSpec]:
    return [ToolSpec(t.name, t.description or "", dict(t.parameters_json_schema)) for t in params.function_tools]


def model_supports_vision(deps: AgentDeps, model_id: str) -> bool:
    if deps.provider is not None:
        declared = getattr(deps.provider, "supports_vision", None)
        if declared is not None:
            return bool(declared)
    cfg = deps.gw.config.models.get(model_id)
    declared_cfg = getattr(cfg, "vision", None) if cfg is not None else None
    if declared_cfg is None:
        info = deps.gw.catalog_cache.find_model(model_id)
        if info is not None and info.vision is not None:
            declared_cfg = info.vision
    return supports_vision(model_id, declared=declared_cfg)


class _DeltaFlusher:
    """Coalesces rapid streaming text chunks into ~60 ms async `events.publish` bursts."""

    def __init__(self, deps: AgentDeps, *, interval_s: float = DELTA_COALESCE_S):
        self._deps = deps
        self._interval_s = interval_s
        self._queue: asyncio.Queue[str | None] = asyncio.Queue()
        self._task: asyncio.Task[None] | None = None

    def start(self) -> None:
        self._task = asyncio.create_task(self._run())

    def push(self, chunk: str) -> None:
        if chunk:
            self._queue.put_nowait(chunk)

    async def stop(self, *, cancel: bool = False) -> None:
        if self._task is None:
            return
        if cancel:
            self._task.cancel()
            with suppress(asyncio.CancelledError):
                await self._task
            return
        self._queue.put_nowait(None)
        await self._task

    async def _publish(self, text: str) -> None:
        assert self._deps.actor is not None and self._deps.session is not None
        await asyncio.to_thread(
            events.publish,
            self._deps.core,
            self._deps.session.lab_id,
            "message.delta",
            owner=self._deps.actor.id,
            session=self._deps.session.id,
            text=text,
        )

    async def _run(self) -> None:
        buf: list[str] = []
        done = False
        while not done:
            item = await self._queue.get()
            if item is None:
                break
            buf.append(item)
            deadline = asyncio.get_running_loop().time() + self._interval_s
            while True:
                remaining = deadline - asyncio.get_running_loop().time()
                if remaining <= 0:
                    break
                try:
                    nxt = await asyncio.wait_for(self._queue.get(), timeout=remaining)
                except TimeoutError:
                    break
                if nxt is None:
                    done = True
                    break
                buf.append(nxt)
            if buf:
                await self._publish("".join(buf))
                buf.clear()


async def _release_after_reserve(reserve_task: asyncio.Task[int], gw: LlmGateway) -> None:
    try:
        rid = await asyncio.wait_for(asyncio.shield(reserve_task), timeout=5.0)
        if rid and rid > 0:
            await asyncio.shield(asyncio.to_thread(gw.release, rid))
    except Exception:
        log.warning("failed releasing token reservation after cancel during reserve", exc_info=True)


def _reserved_output_tokens(max_tokens: int | None) -> int:
    return 4096 if max_tokens is None else max(1, min(max_tokens, 8192))


def _reserve_tokens(ap_msgs: list[Message], ap_tools: list[ToolSpec], max_tokens: int | None) -> int:
    return estimate_messages_tokens(ap_msgs, ap_tools) + _reserved_output_tokens(max_tokens)


def _format_retry_note(model_id: str, attempt: int, max_retries: int, delay: float, reason: str) -> str:
    prefix = f"{model_id}: "
    cleaned = reason[len(prefix):] if reason.startswith(prefix) else reason
    short = " ".join((cleaned or "transient error").split())[:120]
    secs = int(round(delay))
    return f"_Temporary error from {model_id} ({short}) — retrying {attempt}/{max_retries} in {secs}s…_\n"


_VISION_DEGRADE_MARKERS = (
    "safety screening",
    "image",
    "vision",
    "multimodal",
    "media",
    "content must be a string",
    "invalid content type",
    "image_url",
)
_VISION_FATAL_MARKERS = (*AUTH_MARKERS, *DAILY_QUOTA, "notfounderror", "does not have this model")


def _has_images(messages: Sequence[Message]) -> bool:
    return any(bool(m.attachments) for m in messages)


def _strip_image_attachments(messages: Sequence[Message], reason: str) -> list[Message]:
    out: list[Message] = []
    for m in messages:
        if not m.attachments:
            out.append(m)
            continue
        notes = [f"[image omitted: {reason}; artifact ref: {att.name or 'unknown'}]" for att in m.attachments]
        text = "\n".join(part for part in (m.content, *notes) if part)
        out.append(Message(m.role, text, tool_calls=m.tool_calls, tool_call_id=m.tool_call_id))
    return out


def _is_vision_degradable(err: LLMError) -> bool:
    low = str(err).lower()
    if any(marker in low for marker in _VISION_FATAL_MARKERS):
        return False
    return bool(err.another_may_work) or any(marker in low for marker in _VISION_DEGRADE_MARKERS)


class GatewayModel(Model):
    """Pydantic AI `Model` delegating to AutoPwn's `LlmGateway` (budgets, failover, vision, streaming)."""

    def __init__(self, deps: AgentDeps, *, on_retry: OnRetry | None = None):
        super().__init__()
        self._deps = deps
        self._on_retry = on_retry

    @property
    def model_name(self) -> str:
        return self._deps.model_id or "autopwn-gateway"

    @property
    def system(self) -> str:
        return "autopwn-gateway"

    def _make_retry_callback(self, flusher: _DeltaFlusher) -> OnRetry:
        deps = self._deps

        def _on_llm_retry(model_id: str, attempt: int, max_retries: int, delay: float, err: LLMError) -> None:
            safe_msg = redact_keys(deps.gw.config, str(err))
            log.warning(
                "agent session %s retrying %s (%d/%d) in %.0fs: %s",
                deps.session_id, model_id, attempt, max_retries, delay, safe_msg[:160],
            )
            flusher.push(_format_retry_note(model_id, attempt, max_retries, delay, safe_msg))
            if self._on_retry is None:
                return
            try:
                safe_err = LLMError(safe_msg, another_may_work=err.another_may_work)
                if hasattr(err, "retryable"):
                    safe_err.retryable = err.retryable  # type: ignore[attr-defined]
                self._on_retry(model_id, attempt, max_retries, delay, safe_err)
            except Exception:
                log.warning("on_retry callback failed for session %s", deps.session_id, exc_info=True)

        return _on_llm_retry

    async def _invoke_provider(
        self,
        ap_msgs: list[Message],
        ap_tools: list[ToolSpec],
        flusher: _DeltaFlusher,
    ) -> Any:
        deps = self._deps
        active = deps.provider or deps.gw.chain(deps.model_id)
        streamed = [False]

        def _on_text(chunk: str) -> None:
            if chunk:
                streamed[0] = True
            flusher.push(chunk)

        try:
            if isinstance(active, Failover):
                return await active.acomplete(
                    ap_msgs, ap_tools, max_tokens=deps.max_tokens,
                    on_text=_on_text, on_retry=self._make_retry_callback(flusher),
                    prepare_messages=lambda mid, msgs: (
                        msgs if model_supports_vision(deps, mid)
                        else _strip_image_attachments(msgs, f"fallback model {mid} does not support vision")
                    ),
                )
            return await active.acomplete(ap_msgs, ap_tools, max_tokens=deps.max_tokens, on_text=_on_text)
        except LLMError as err:
            if not _has_images(ap_msgs) or streamed[0] or not _is_vision_degradable(err):
                raise
            log.warning(
                "vision LLM call failed for session %s (%s); degrading to text-only retry",
                deps.session_id, redact_keys(deps.gw.config, str(err))[:160],
            )
            text_only = _strip_image_attachments(ap_msgs, "upstream vision service temporarily unavailable")
            if isinstance(active, Failover):
                return await active.acomplete(
                    text_only, ap_tools, max_tokens=deps.max_tokens,
                    on_text=flusher.push, on_retry=self._make_retry_callback(flusher),
                )
            return await active.acomplete(text_only, ap_tools, max_tokens=deps.max_tokens, on_text=flusher.push)

    async def request(
        self,
        messages: list[ModelMessage],
        model_settings: ModelSettings | None,
        model_request_parameters: ModelRequestParameters,
    ) -> ModelResponse:
        del model_settings  # pydantic-ai Model.request signature; gateway owns generation settings
        deps = self._deps
        assert deps.actor is not None and deps.session is not None
        ap_msgs = to_autopwn_messages(messages, deps.system_prompt_text, allow_images=deps.vision_enabled)
        ap_tools = to_tool_specs(model_request_parameters)
        want = _reserve_tokens(ap_msgs, ap_tools, deps.max_tokens)

        cancel_box = [False]

        def _reserve_or_release() -> int:
            rid = deps.gw.reserve(deps.session.lab_id, deps.actor.id, deps.model_id, "agent", want)
            if cancel_box[0]:
                deps.gw.release(rid)
                return -1
            return rid

        reserve_task = asyncio.create_task(asyncio.to_thread(_reserve_or_release))
        try:
            row_id = await asyncio.shield(reserve_task)
        except asyncio.CancelledError:
            cancel_box[0] = True
            await _release_after_reserve(reserve_task, deps.gw)
            raise
        if row_id < 0:
            raise asyncio.CancelledError

        deps.active_reservation_id = row_id
        flusher = _DeltaFlusher(deps)
        flusher.start()
        cancelled = False
        try:
            reply = await self._invoke_provider(ap_msgs, ap_tools, flusher)
        except asyncio.CancelledError:
            cancelled = True
            await asyncio.shield(asyncio.to_thread(deps.gw.release, row_id))
            deps.active_reservation_id = None
            raise
        except LLMError as e:
            await asyncio.shield(asyncio.to_thread(deps.gw.release, row_id))
            deps.active_reservation_id = None
            raise ServiceError(redact_keys(deps.gw.config, str(e)), "llm_failed") from e
        except BaseException:
            await asyncio.shield(asyncio.to_thread(deps.gw.release, row_id))
            deps.active_reservation_id = None
            raise
        finally:
            await flusher.stop(cancel=cancelled)

        deps.active_reservation_id = None
        spend = Spend(
            reply.usage.tokens_in or max(0, want - _reserved_output_tokens(deps.max_tokens)),
            reply.usage.tokens_out,
            reply.usage.cost,
        )
        await asyncio.shield(asyncio.to_thread(deps.gw.settle, row_id, spend))
        deps.calls += 1
        deps.steps += 1
        if reply.content or reply.tool_calls:
            await asyncio.to_thread(deps_mod.post_assistant, deps.core, deps.session_id, reply, spend)

        parts: list[ModelResponsePart] = []
        if reply.content:
            parts.append(TextPart(content=reply.content))
        for c in reply.tool_calls:
            parts.append(ToolCallPart(tool_name=c.name, args=dict(c.arguments), tool_call_id=c.id))
        return ModelResponse(
            parts=parts or [TextPart(content="")],
            usage=RequestUsage(input_tokens=spend.tokens_in, output_tokens=spend.tokens_out),
            model_name=reply.model or deps.model_id,
            finish_reason="length" if reply.cut_off else None,
        )
