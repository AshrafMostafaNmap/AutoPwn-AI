"""The agent's toolkit: lazy exports for registry dispatch, output envelope, and loop guard."""
from __future__ import annotations

import importlib
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from .envelope import Framed, read_artifact, wrap
    from .loopguard import LoopGuard
    from .registry import ToolResult, dispatch, plan_from_args, specs

_LAZY_EXPORTS: dict[str, tuple[str, str | None]] = {
    "Framed": (".envelope", "Framed"),
    "read_artifact": (".envelope", "read_artifact"),
    "wrap": (".envelope", "wrap"),
    "LoopGuard": (".loopguard", "LoopGuard"),
    "ToolResult": (".registry", "ToolResult"),
    "dispatch": (".registry", "dispatch"),
    "plan_from_args": (".registry", "plan_from_args"),
    "specs": (".registry", "specs"),
    "envelope": (".envelope", None),
    "loopguard": (".loopguard", None),
    "registry": (".registry", None),
}

__all__ = [
    "Framed",
    "LoopGuard",
    "ToolResult",
    "dispatch",
    "plan_from_args",
    "read_artifact",
    "specs",
    "wrap",
]


def __getattr__(name: str) -> Any:
    target = _LAZY_EXPORTS.get(name)
    if target is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    mod_name, attr = target
    module = importlib.import_module(mod_name, __name__)
    value = module if attr is None else getattr(module, attr)
    globals()[name] = value
    return value


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(__all__))
