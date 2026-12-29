"""A model that follows a script: the whole agent can be tested without a key, a cost or a surprise."""
from __future__ import annotations

from collections.abc import Callable, Iterable, Sequence

from .types import LLMError, Message, OnText, Reply, ToolCall, ToolSpec, Usage

Step = Reply | LLMError | Callable[[Sequence[Message], Sequence[ToolSpec]], Reply]


def say(text: str) -> Reply:
    return Reply(text, usage=Usage(100, 20))


def call(name: str, text: str = "", **arguments) -> Reply:
    return calls((name, arguments), text=text)


def calls(*wanted: tuple[str, dict], text: str = "") -> Reply:
    return Reply(text, tuple(ToolCall(f"call_{i}", name, arguments) for i, (name, arguments) in enumerate(wanted)), Usage(100, 20))


class ScriptedProvider:
    """Plays its steps in order. `seen` keeps what it was sent: (messages, tools)."""

    def __init__(self, steps: Iterable[Step]):
        self.steps = list(steps)
        self.seen: list[tuple[list[Message], list[ToolSpec]]] = []

    def complete(self, messages: Sequence[Message], tools: Sequence[ToolSpec] = (), *, max_tokens: int | None = None,
                 on_text: OnText | None = None) -> Reply:
        self.seen.append((list(messages), list(tools)))
        if not self.steps:
            raise AssertionError("the script has ended, but the agent asked again")
        step = self.steps.pop(0)
        if isinstance(step, LLMError):
            raise step
        reply = step if isinstance(step, Reply) else step(messages, tools)
        if on_text and reply.content:
            on_text(reply.content)
        return reply

    async def acomplete(self, messages: Sequence[Message], tools: Sequence[ToolSpec] = (), *, max_tokens: int | None = None,
                        on_text: OnText | None = None) -> Reply:
        return self.complete(messages, tools, max_tokens=max_tokens, on_text=on_text)
