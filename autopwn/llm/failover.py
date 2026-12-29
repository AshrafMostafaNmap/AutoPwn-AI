"""When a model is busy or down, use the next one. A request that is itself wrong is not tried elsewhere."""
from __future__ import annotations

import asyncio
import logging
import threading
import time
from collections.abc import Awaitable, Callable, Sequence

from .types import LLMError, LLMProvider, Message, OnText, Reply, ToolSpec

log = logging.getLogger(__name__)
COOLDOWN = 60.0                                     # seconds a model that just failed is left alone
RETRY_BACKOFFS: tuple[float, ...] = (5.0, 10.0, 15.0)
LAST_RESORT_TRIES = 1 + len(RETRY_BACKOFFS)         # initial try + progressive 5s -> 10s -> 15s retries

OnRetry = Callable[[str, int, int, float, LLMError], None]

# Fallback markers for plain LLMError instances lacking an explicit `retryable` attribute.
_NO_RETRY_TEXT = (
    "free-models-per-day",
    "per-day",
    "daily quota",
    "daily limit",
    "quota exceeded for day",
    "requests per day",
    "exceeded your current quota",
    "insufficient_quota",
    "authenticationerror",
    "permissiondeniederror",
    "refused the key",
    "invalid api key",
    "invalid_api_key",
    "incorrect api key",
    "notfounderror",
    "does not have this model",
)


def _should_retry(err: LLMError) -> bool:
    if not err.another_may_work:
        return False
    explicit = getattr(err, "retryable", None)
    if explicit is not None:
        return bool(explicit)
    low = str(err).lower()
    return not any(marker in low for marker in _NO_RETRY_TEXT)


def _final_error(failed: list[str]) -> LLMError:
    unique = list(dict.fromkeys(failed))
    return LLMError("; ".join(unique) or "no model is configured", another_may_work=bool(unique))


class Failover:
    def __init__(
        self,
        chain: Sequence[tuple[str, Callable[[], LLMProvider]]],
        *,
        cooling: dict[str, float] | None = None,
        clock: Callable[[], float] = time.monotonic,
        lock: threading.Lock | None = None,
        backoffs: Sequence[float] = RETRY_BACKOFFS,
        sleep: Callable[[float], None] = time.sleep,
        asleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
        on_retry: OnRetry | None = None,
    ):
        """`chain`: (model id, how to make its provider), in order. `cooling` is shared between calls."""
        self.chain, self.clock = list(chain), clock
        self.cooling = {} if cooling is None else cooling
        self._lock = lock or threading.Lock()
        self.backoffs = tuple(max(0.0, float(b)) for b in backoffs)
        self.sleep = sleep
        self.asleep = asleep
        self.on_retry = on_retry

    def _active_links(self) -> list[tuple[str, Callable[[], LLMProvider]]]:
        now = self.clock()
        with self._lock:
            for k in [m for m, until in self.cooling.items() if until <= now]:
                del self.cooling[k]
            return [link for link in self.chain if self.cooling.get(link[0], 0.0) <= now] or list(self.chain)

    def _cool(self, model_id: str) -> None:
        now = self.clock()
        with self._lock:
            self.cooling[model_id] = now + COOLDOWN

    def _attempts(self) -> list[tuple[str, Callable[[], LLMProvider], int]]:
        links = self._active_links()
        last = len(links) - 1
        last_tries = 1 + len(self.backoffs)
        return [(model_id, make, last_tries if i == last else 1) for i, (model_id, make) in enumerate(links)]

    def _notify_retry(
        self,
        model_id: str,
        retry_num: int,
        max_retries: int,
        delay: float,
        err: LLMError,
        on_retry: OnRetry | None,
    ) -> None:
        log.warning(
            "LLM call to %s failed (%s); retrying %d/%d in %.0fs",
            model_id, str(err)[:160], retry_num, max_retries, delay,
        )
        cb = on_retry or self.on_retry
        if cb is None:
            return
        try:
            cb(model_id, retry_num, max_retries, delay, err)
        except Exception:
            log.warning("LLM retry callback failed for %s", model_id, exc_info=True)

    def _handle_error(
        self,
        model_id: str,
        attempt: int,
        tries: int,
        said: bool,
        err: LLMError,
        failed: list[str],
        *,
        on_retry: OnRetry | None = None,
        has_fallback: bool = False,
    ) -> float | None:
        if not err.another_may_work or said:        # half an answer was shown: another model would start over
            raise err
        failed.append(str(err))
        if _should_retry(err) and attempt + 1 < tries:
            delay = self.backoffs[attempt] if attempt < len(self.backoffs) else self.backoffs[-1]
            self._notify_retry(model_id, attempt + 1, tries - 1, delay, err, on_retry)
            return delay
        self._cool(model_id)
        if has_fallback:
            log.warning("LLM call to %s failed (%s); failing over to next model", model_id, str(err)[:160])
        return None

    def complete(
        self,
        messages: Sequence[Message],
        tools: Sequence[ToolSpec] = (),
        *,
        max_tokens: int | None = None,
        on_text: OnText | None = None,
        on_retry: OnRetry | None = None,
        prepare_messages: Callable[[str, Sequence[Message]], Sequence[Message]] | None = None,
    ) -> Reply:
        failed: list[str] = []
        plan = self._attempts()
        for idx, (model_id, make, tries) in enumerate(plan):
            has_fallback = idx + 1 < len(plan)
            call_msgs = prepare_messages(model_id, messages) if prepare_messages is not None else messages
            for attempt in range(tries):
                said = False

                def speak(words: str) -> None:
                    nonlocal said
                    said = True
                    on_text(words)
                try:
                    return make().complete(call_msgs, tools, max_tokens=max_tokens, on_text=speak if on_text else None)
                except LLMError as e:
                    delay = self._handle_error(
                        model_id, attempt, tries, said, e, failed, on_retry=on_retry, has_fallback=has_fallback,
                    )
                    if delay is None:
                        break
                    if delay > 0:
                        self.sleep(delay)
        raise _final_error(failed)

    async def acomplete(
        self,
        messages: Sequence[Message],
        tools: Sequence[ToolSpec] = (),
        *,
        max_tokens: int | None = None,
        on_text: OnText | None = None,
        on_retry: OnRetry | None = None,
        prepare_messages: Callable[[str, Sequence[Message]], Sequence[Message]] | None = None,
    ) -> Reply:
        failed: list[str] = []
        plan = self._attempts()
        for idx, (model_id, make, tries) in enumerate(plan):
            has_fallback = idx + 1 < len(plan)
            call_msgs = prepare_messages(model_id, messages) if prepare_messages is not None else messages
            for attempt in range(tries):
                said = False

                def speak(words: str) -> None:
                    nonlocal said
                    said = True
                    on_text(words)
                try:
                    return await make().acomplete(call_msgs, tools, max_tokens=max_tokens, on_text=speak if on_text else None)
                except LLMError as e:
                    delay = self._handle_error(
                        model_id, attempt, tries, said, e, failed, on_retry=on_retry, has_fallback=has_fallback,
                    )
                    if delay is None:
                        break
                    if delay > 0:
                        await self.asleep(delay)
        raise _final_error(failed)
