"""Load the system prompt for a mode with catalog-generated menus and digest versioning."""
from __future__ import annotations

from functools import cache
from pathlib import Path

from ..domain import sha256_text
from ..domain.agent_plan import Mode
from ..services import toolcatalog

_DIR = Path(__file__).parent / "prompts"
_FILES = {Mode.PLAN: "plan.md", Mode.EXECUTE: "execute.md", Mode.VALIDATE: "validate.md"}


@cache
def _read(name: str) -> str:
    return (_DIR / name).read_text(encoding="utf-8").strip()


def system_prompt(mode: Mode, *, allowed_caps: set[str] | frozenset[str] | None = None) -> str:
    """Base rules plus mode template with live catalog menus and slot limits injected."""
    raw = f"{_read('base.md')}\n\n{_read(_FILES[mode])}"
    if mode is Mode.VALIDATE:
        validate_menu = toolcatalog.tier1_directory(Mode.VALIDATE, allowed_caps)
        raw = raw.replace("{{VALIDATE_TOOL_MENU}}", validate_menu or "(no permitted validation tools)")
    return raw.replace("{{MAX_ACTIVE}}", str(toolcatalog.MAX_ACTIVE))


def version() -> str:
    """Short SHA-256 of all prompt templates plus the live tool catalog digest."""
    joined = "\0".join([*(_read(n) for n in ["base.md", *_FILES.values()]), toolcatalog.catalog_digest()])
    return "p-" + sha256_text(joined)[:12]
