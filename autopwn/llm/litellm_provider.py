"""One model, through LiteLLM. LiteLLM is loaded on the first call, so only the agent ever loads it."""
from __future__ import annotations

import base64
import json
import math
import os
import re
from collections.abc import Sequence
from functools import cache
from typing import Any

from .catalog import PROVIDERS, provider_of
from .config import Config, redact_keys
from .types import LLMError, Message, OnText, Reply, ToolCall, ToolSpec, Usage, estimate_tokens

# Failures another model could avoid. A request that is itself wrong fails everywhere.
SWITCH = frozenset({"RateLimitError", "ServiceUnavailableError", "InternalServerError", "BadGatewayError", "Timeout", "APITimeoutError",
                    "APIConnectionError", "APIError", "AuthenticationError", "PermissionDeniedError", "NotFoundError",
                    "TimeoutError", "ConnectionError", "ConnectionResetError"})
# Failover may still try another model with a different key/endpoint, but never sleep-retry the same one.
NO_RETRY_KINDS = frozenset({"AuthenticationError", "PermissionDeniedError", "NotFoundError"})
# The request itself is wrong: it fails on every model, so never fail it over (G84), whatever the message says.
NEVER_SWITCH = frozenset({"BadRequestError", "ContextWindowExceededError", "UnprocessableEntityError",
                          "InvalidRequestError", "ContentPolicyViolationError", "UnsupportedParamsError"})
# Transport blips worth retrying when litellm wraps them in an unfamiliar type (e.g. MidStreamFallbackError).
# Only consulted for wrapper/unknown types (a known request error above is never rescued by a word in its text).
TRANSIENT = ("empty response", "empty answer", "overloaded", "temporarily unavailable", "service unavailable",
             "bad gateway", "gateway timeout", "please try again", "timed out", "timeout", "rate limit",
             "too many requests", "connection reset", "connection error", "connection refused",
             "connection aborted", "server disconnected", "network is unreachable", "broken pipe",
             "eof occurred", "econnreset", "midstreamfallback")
# Daily quota exhaustion will not recover in 5s/10s/15s: fail over immediately instead of hanging.
DAILY_QUOTA = ("free-models-per-day", "per-day", "daily quota", "daily limit", "quota exceeded for day",
               "requests per day", "exceeded your current quota", "insufficient_quota")
# Auth/key errors wrapped inside a generic SWITCH class (e.g. APIError) must skip same-model retries.
AUTH_MARKERS = ("invalid api key", "invalid_api_key", "incorrect api key", "unauthorized",
                "authentication failed", "permission denied", "the provider refused the key",
                "authenticationerror", "permissiondeniederror")
# A refusal/moderation is the request's own fault: never fail it over to another model (G84), whatever the type says.
REFUSAL = ("content management policy", "content filter", "content_filter", "content policy", "flagged",
           "moderation", "safety system", "responsible ai", "jailbreak")
EXPLAIN = {
    "RateLimitError": "the provider is limiting requests, try again shortly",
    "AuthenticationError": "the provider refused the key, an administrator must check it",
    "PermissionDeniedError": "the provider refused the key, an administrator must check it",
    "NotFoundError": "the provider does not have this model, or the key may not use it",
    "ContextWindowExceededError": "the conversation is too long for this model",
    "Timeout": "the provider did not answer in time",
    "APIConnectionError": "the provider cannot be reached",
}


@cache
def _litellm() -> Any:
    os.environ.setdefault("LITELLM_LOCAL_MODEL_COST_MAP", "True")       # else it downloads the table on import
    import litellm
    litellm.drop_params = True
    litellm.suppress_debug_info = True
    litellm.telemetry = False
    return litellm


def _detail(e: Exception) -> str:
    """The human part of a provider's error."""
    found = re.search(r'"(?:message|detail)"\s*:\s*"((?:[^"\\]|\\.){1,300})', str(e))
    return (found.group(1) if found else str(e).strip().split("\n")[0])[:300]


def _arguments(text: Any) -> dict[str, Any]:
    """A model may send something that is not a JSON object. The tool's own check then tells it so."""
    if isinstance(text, dict):
        return text
    if text is None:
        return {}
    if not isinstance(text, str):
        return {"_not_json": str(text)[:500]}
    try:
        value = json.loads(text or "{}")
    except ValueError:
        return {"_not_json": text[:500]}
    return value if isinstance(value, dict) else {"_not_json": text[:500]}


def _classify_error(kind: str, low: str) -> tuple[bool, bool]:
    """Return `(another_may_work, retryable)` for a provider exception."""
    if kind in NEVER_SWITCH or any(m in low for m in REFUSAL):
        return False, False                             # the request's own fault: no model would do better (G84)
    if kind in NO_RETRY_KINDS:
        return True, False                              # skip sleeping on bad keys / missing models
    if any(m in low for m in DAILY_QUOTA):
        return True, False                              # daily cap won't clear in 5s/10s/15s
    if kind in SWITCH:
        return True, not any(m in low for m in AUTH_MARKERS)
    if any(m in low for m in TRANSIENT):
        return True, True                               # a wrapper/unknown type: trust only clear transport wording
    return False, False


def _extract_content(message: Any) -> str:
    raw = getattr(message, "content", None)
    if isinstance(raw, str):
        return raw
    if isinstance(raw, list):
        return "".join(str(item.get("text", "")) if isinstance(item, dict) else str(item) for item in raw)
    return ""


_REASONING_TOKENS = (
    "/o1", "/o3", "/o4", "deepseek-r1", "qwq",
    ":thinking", "-thinking", "reasoning", "gpt-5",
)
_AUTO_ROUTER_MODELS = ("openrouter/free", "openrouter/auto")
_ALLOWED_IMAGE_MIMES = frozenset({"image/png", "image/jpeg", "image/webp"})
_VALID_IMAGE_DETAILS = frozenset({"auto", "low", "high"})


def _normalize_model_name(model_id: str) -> str:
    if model_id.startswith("openai_compatible/"):
        return "openai/" + model_id.split("/", 1)[1]
    return model_id


def _is_nvidia_vision_model(model_id: str) -> bool:
    if not model_id.startswith("nvidia_nim/"):
        return False
    low = model_id.lower()
    return "-vl-" in low or low.endswith("-vl") or "vision" in low or "omni" in low


def supports_vision(model_id: str, *, declared: bool | None = None) -> bool:
    """Return True if the model accepts images. Explicit `llm.json` override wins first."""
    if declared is not None:
        return bool(declared)
    if not model_id:
        return False
    try:
        if bool(_litellm().supports_vision(model=_normalize_model_name(model_id))):
            return True
    except Exception:
        pass
    return _is_nvidia_vision_model(model_id)


def estimate_image_tokens(width: int = 1280, height: int = 720, detail: str = "auto") -> int:
    """Conservative OpenAI-style tile token reservation for one image attachment."""
    if detail == "low":
        return 85
    w = float(max(1, int(width)))
    h = float(max(1, int(height)))
    if max(w, h) > 2048.0:
        scale = 2048.0 / max(w, h)
        w, h = w * scale, h * scale
    if min(w, h) > 768.0:
        scale = 768.0 / min(w, h)
        w, h = w * scale, h * scale
    tiles = math.ceil(w / 512.0) * math.ceil(h / 512.0)
    return 85 + 170 * tiles


def estimate_messages_tokens(messages: Sequence[Message], tools: Sequence[ToolSpec] = ()) -> int:
    """Estimate text + tool + conservative image attachment tokens for budget reservation."""
    base = estimate_tokens(messages, tools)
    img_tokens = sum(estimate_image_tokens(detail=att.detail) for m in messages for att in m.attachments)
    return base + img_tokens


def _encode_image_part(att: Any) -> dict[str, Any]:
    if att.media_type not in _ALLOWED_IMAGE_MIMES:
        raise ValueError(f"unsupported image media type: {att.media_type}")
    raw = bytes(att.data)
    if not raw:
        raise ValueError("image attachment is empty")
    detail = att.detail if att.detail in _VALID_IMAGE_DETAILS else "auto"
    b64 = base64.b64encode(raw).decode("ascii")
    return {"type": "image_url", "image_url": {"url": f"data:{att.media_type};base64,{b64}", "detail": detail}}


def _supports_prompt_cache(model_id: str) -> bool:
    low = (model_id or "").lower()
    return low.startswith("anthropic/") or low.startswith("openrouter/anthropic/")


def _is_reasoning_model(model_id: str) -> bool:
    low = (model_id or "").lower()
    return any(tok in low for tok in _REASONING_TOKENS)


def _anthropic_fallback_max(model: str) -> int:
    try:
        info = _litellm().get_model_info(model)
        val = info.get("max_output_tokens") if isinstance(info, dict) else None
        if isinstance(val, int) and not isinstance(val, bool) and val > 0:
            return val
    except Exception:
        pass
    return 8192


def _is_auto_router_model(model_id: str) -> bool:
    low = (model_id or "").lower()
    return any(tok in low for tok in _AUTO_ROUTER_MODELS)


def _as_openai(m: Message) -> dict[str, Any]:
    if m.role == "tool":
        return {"role": "tool", "tool_call_id": m.tool_call_id, "content": m.content}
    if m.attachments:
        parts: list[dict[str, Any]] = []
        if m.content:
            parts.append({"type": "text", "text": m.content})
        parts.extend(_encode_image_part(att) for att in m.attachments)
        out: dict[str, Any] = {"role": m.role, "content": parts}
    else:
        out = {"role": m.role, "content": m.content}
    if m.tool_calls:
        out["tool_calls"] = [{"id": c.id, "type": "function", "function": {"name": c.name, "arguments": json.dumps(c.arguments)}}
                             for c in m.tool_calls]
    return out


async def acount_tokens(
    model_id: str,
    messages: Sequence[Message],
    tools: Sequence[ToolSpec] = (),
    *,
    api_key: str = "",
    api_base: str = "",
) -> int:
    """Count multimodal tokens via LiteLLM, falling back cleanly to conservative local estimation."""
    fallback = estimate_messages_tokens(messages, tools)
    try:
        oai_messages = [_as_openai(m) for m in messages]
        oai_tools = (
            [{"type": "function", "function": {"name": t.name, "description": t.description, "parameters": t.parameters}}
             for t in tools]
            if tools
            else None
        )
        kwargs: dict[str, Any] = {
            "model": _normalize_model_name(model_id),
            "messages": oai_messages,
            "api_key": api_key or "none",
        }
        if oai_tools:
            kwargs["tools"] = oai_tools
        if api_base:
            kwargs["api_base"] = api_base
        resp = await _litellm().acount_tokens(**kwargs)
        total = resp.get("total_tokens") if isinstance(resp, dict) else getattr(resp, "total_tokens", resp)
        if isinstance(total, int) and not isinstance(total, bool) and total > 0:
            return total
    except Exception:
        pass
    return fallback


def _as_cached_openai(m: Message, *, use_cache: bool) -> dict[str, Any]:
    out = _as_openai(m)
    if use_cache and m.role == "system" and isinstance(out.get("content"), str) and out["content"]:
        out["content"] = [{"type": "text", "text": out["content"], "cache_control": {"type": "ephemeral"}}]
    return out


class LiteLLMProvider:
    def __init__(self, model_id: str, *, api_key: str = "", api_base: str = "", timeout: float = 120.0, retries: int = 0):
        # Default retries=0 so Failover owns progressive 5s -> 10s -> 15s retries, notifications, and cancellation.
        self.model_id, self.api_key, self.timeout, self.retries = model_id, (api_key or "").strip(), timeout, retries
        self.api_base = api_base or PROVIDERS[provider_of(model_id)].api_base

    def _scrub_key(self, text: str) -> str:
        cfg = Config(keys={"K": self.api_key}) if self.api_key and len(self.api_key) >= 4 else Config()
        return redact_keys(cfg, text)

    def _emit_delta(self, chunk: Any, on_text: OnText) -> None:
        choices = getattr(chunk, "choices", None) or ()
        delta = getattr(choices[0], "delta", None) if choices else None
        words = getattr(delta, "content", None)
        if isinstance(words, str) and words:
            on_text(words)

    def _finish_stream(self, litellm: Any, chunks: list[Any], messages: list[dict[str, Any]]) -> Reply:
        if not chunks:
            raise LLMError(f"{self.model_id}: the provider sent an empty answer", another_may_work=True)
        return self._reply(litellm, litellm.stream_chunk_builder(chunks, messages=messages))

    def _request(self, messages: Sequence[Message], tools: Sequence[ToolSpec], max_tokens: int | None = None) -> dict[str, Any]:
        model = _normalize_model_name(self.model_id)
        use_cache = _supports_prompt_cache(self.model_id)
        reasoning = _is_reasoning_model(self.model_id)
        auto_router = _is_auto_router_model(self.model_id)
        needs_headroom = reasoning or auto_router
        # A key is always passed: without one LiteLLM would take any key it finds in the environment.
        request: dict[str, Any] = {
            "model": model,
            "messages": [_as_cached_openai(m, use_cache=use_cache) for m in messages],
            "timeout": self.timeout,
            "num_retries": self.retries,
            "api_key": self.api_key or "none",
        }
        if max_tokens is None:
            if model.startswith("anthropic/"):
                request["max_tokens"] = _anthropic_fallback_max(model)
        elif needs_headroom:
            floor = 16384 if max_tokens >= 4096 else 4096
            request["max_tokens"] = max(max_tokens, floor)
        else:
            request["max_tokens"] = max_tokens
        if not needs_headroom:
            request["temperature"] = 0.2
        if self.api_base:
            request["api_base"] = self.api_base
        if tools:
            request["tools"] = [{"type": "function", "function": {"name": t.name, "description": t.description, "parameters": t.parameters}}
                                for t in tools]
        return request

    def _error(self, e: Exception) -> LLMError:
        kind = type(e).__name__
        detail = self._scrub_key(_detail(e))
        low = f"{detail} {e}".lower()
        switchable, retryable = _classify_error(kind, low)
        why = EXPLAIN.get(kind)
        msg = f"{self.model_id}: {why} ({detail})" if why else f"{self.model_id}: {detail}"
        err = LLMError(self._scrub_key(msg), another_may_work=switchable)
        err.retryable = retryable  # type: ignore[attr-defined]
        return err

    def complete(self, messages: Sequence[Message], tools: Sequence[ToolSpec] = (), *, max_tokens: int | None = None,
                 on_text: OnText | None = None) -> Reply:
        litellm, request = _litellm(), self._request(messages, tools, max_tokens)
        try:
            if on_text is None:
                return self._reply(litellm, litellm.completion(**request))
            chunks = []
            for chunk in litellm.completion(**request, stream=True, stream_options={"include_usage": True}):
                chunks.append(chunk)
                self._emit_delta(chunk, on_text)
            return self._finish_stream(litellm, chunks, request["messages"])
        except LLMError:
            raise
        except Exception as e:
            raise self._error(e) from e

    async def acomplete(self, messages: Sequence[Message], tools: Sequence[ToolSpec] = (), *, max_tokens: int | None = None,
                        on_text: OnText | None = None) -> Reply:
        """The async path the agent loop uses (G79), so a turn can be cancelled mid-call."""
        litellm, request = _litellm(), self._request(messages, tools, max_tokens)
        try:
            if on_text is None:
                return self._reply(litellm, await litellm.acompletion(**request))
            chunks = []
            async for chunk in await litellm.acompletion(**request, stream=True, stream_options={"include_usage": True}):
                chunks.append(chunk)
                self._emit_delta(chunk, on_text)
            return self._finish_stream(litellm, chunks, request["messages"])
        except LLMError:
            raise
        except Exception as e:
            raise self._error(e) from e

    def _cost(self, litellm: Any, response: Any) -> float | None:
        try:
            raw_cost = litellm.completion_cost(completion_response=response, model=self.model_id)
            parsed = float(raw_cost) if raw_cost is not None else None
            return parsed if parsed is not None and math.isfinite(parsed) and parsed >= 0 else None
        except Exception:                           # unknown model or image-token mispricing
            return None

    def _reply(self, litellm: Any, response: Any) -> Reply:
        if response is None or not getattr(response, "choices", None):
            raise LLMError(f"{self.model_id}: the provider sent an empty answer", another_may_work=True)
        choice, used = response.choices[0], getattr(response, "usage", None)
        message = getattr(choice, "message", None)
        if message is None:
            raise LLMError(f"{self.model_id}: the provider sent an empty answer", another_may_work=True)
        content = _extract_content(message)
        finish = getattr(choice, "finish_reason", None)
        calls = []
        for i, c in enumerate(getattr(message, "tool_calls", None) or ()):
            fn = getattr(c, "function", None)
            if fn is None:
                continue
            calls.append(ToolCall(getattr(c, "id", None) or f"call_{i}", getattr(fn, "name", "") or "",
                                  _arguments(getattr(fn, "arguments", None))))
        if not content.strip() and not calls:
            if finish == "content_filter":
                err = LLMError(
                    f"{self.model_id}: the provider refused the request (content filter)",
                    another_may_work=False,
                )
                err.retryable = False  # type: ignore[attr-defined]
                raise err
            if finish != "length":
                raise LLMError(f"{self.model_id}: the provider sent an empty answer", another_may_work=True)
        cost = self._cost(litellm, response)
        return Reply(content, tuple(calls),
                     Usage(getattr(used, "prompt_tokens", 0) or 0, getattr(used, "completion_tokens", 0) or 0, cost),
                     self.model_id, cut_off=finish == "length")
