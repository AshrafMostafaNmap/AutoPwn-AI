"""What the agent says to a model and hears back, whatever provider is behind it."""
from __future__ import annotations

import json
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from typing import Any, Protocol

CHARS_PER_TOKEN = 4


class LLMError(Exception):
    """A call that failed. `another_may_work`: a different model could answer the same request."""

    def __init__(self, message: str, *, another_may_work: bool = False):
        super().__init__(message)
        self.another_may_work = another_may_work


@dataclass(frozen=True)
class ToolSpec:
    """A tool the model may call. `parameters` is a JSON Schema object."""
    name: str
    description: str
    parameters: dict[str, Any] = field(default_factory=lambda: {"type": "object", "properties": {}})


@dataclass(frozen=True)
class ToolCall:
    id: str
    name: str
    arguments: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class ImageAttachment:
    """Validated raw image bytes sent to a multimodal model (never an external URL)."""
    data: bytes
    media_type: str
    name: str = ""
    detail: str = "auto"


@dataclass(frozen=True)
class Message:
    """Roles: system, user, assistant, tool."""
    role: str
    content: str = ""
    tool_calls: tuple[ToolCall, ...] = ()
    tool_call_id: str = ""              # for role "tool": the call it answers
    attachments: tuple[ImageAttachment, ...] = ()


@dataclass(frozen=True)
class Usage:
    tokens_in: int = 0
    tokens_out: int = 0
    cost: float | None = None           # in US dollars, None when the provider does not say


@dataclass(frozen=True)
class Reply:
    content: str = ""
    tool_calls: tuple[ToolCall, ...] = ()
    usage: Usage = Usage()
    model: str = ""                     # the one that answered, after any failover
    cut_off: bool = False               # it ran into max_tokens


OnText = Callable[[str], None]


class LLMProvider(Protocol):
    def complete(self, messages: Sequence[Message], tools: Sequence[ToolSpec] = (), *, max_tokens: int | None = None,
                 on_text: OnText | None = None) -> Reply:
        """One call. `on_text` gets the words as they arrive. Raises LLMError."""

    async def acomplete(self, messages: Sequence[Message], tools: Sequence[ToolSpec] = (), *, max_tokens: int | None = None,
                        on_text: OnText | None = None) -> Reply:
        """Async equivalent of `complete()` so turns can be cancelled mid-call. Raises LLMError."""


def estimate_tokens(messages: Sequence[Message], tools: Sequence[ToolSpec] = ()) -> int:
    """Close enough to reserve a budget with; the provider's own count settles it."""
    said = sum(len(m.content) + sum(len(c.name) + len(json.dumps(c.arguments)) for c in m.tool_calls) + 16 for m in messages)
    offered = sum(len(t.name) + len(t.description) + len(json.dumps(t.parameters)) for t in tools)
    return (said + offered) // CHARS_PER_TOKEN + 1
