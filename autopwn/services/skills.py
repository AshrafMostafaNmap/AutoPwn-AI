"""Pluggable layered Markdown skills and `/slug` command resolution (P13.5, zero DB migrations).

Three layered scopes (precedence: personal > shared > builtin):
  1. `builtin`  — read-only curated `.md` files packaged in `autopwn/services/builtin_skills/`
  2. `shared`   — staff-managed (admin/supervisor) `.md` files in `<data_dir>/skills/shared/<slug>.md`
  3. `personal` — owner-isolated `.md` files in `<data_dir>/skills/users/<user_id>/<slug>.md`

Safety invariant: skills are methodology guidance ONLY. They never grant tools, expand scope,
override `Policy.check`, or bypass `R15` plan contracts.
"""
from __future__ import annotations

import os
import re
import tempfile
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..db.tables import LabAccess
from . import audit
from .core import Actor, Core
from .errors import Forbidden, Invalid, NotFound

SLUG_RX = re.compile(r"^[a-z0-9][a-z0-9-]{0,47}$")
CMD_RX = re.compile(r"^/([a-zA-Z0-9][a-zA-Z0-9-]{0,47})(?:\s+(.*))?$", re.S)
MAX_BYTES = 16_384
SCOPES = ("builtin", "shared", "personal")
_BUILTIN_DIR = Path(__file__).parent / "builtin_skills"


@dataclass(frozen=True)
class Skill:
    slug: str
    scope: str
    title: str
    description: str
    modes: tuple[str, ...]
    services: tuple[str, ...]
    body: str
    raw: str
    editable: bool


def validate_slug(slug: str) -> str:
    if not isinstance(slug, str) or not SLUG_RX.match(slug):
        raise Invalid("skill slug must match ^[a-z0-9][a-z0-9-]{0,47}$", "invalid_slug")
    return slug


def _validate_scope(scope: str) -> str:
    if scope not in SCOPES:
        raise Invalid("scope must be one of: builtin, shared, personal", "invalid_scope")
    return scope


def _parse_list(val: str) -> tuple[str, ...]:
    cleaned = val.strip().strip("[]")
    if not cleaned:
        return ()
    return tuple(item.strip().strip("\"'").lower() for item in cleaned.split(",") if item.strip())


def parse_markdown(slug: str, scope: str, raw: str, *, editable: bool) -> Skill:
    """Parse optional YAML-subset frontmatter + Markdown body without external unsafe loaders."""
    text = raw.replace("\r\n", "\n")
    meta: dict[str, str] = {}
    body = text
    if text.startswith("---\n"):
        end = text.find("\n---\n", 4)
        if end != -1:
            header = text[4:end]
            body = text[end + 5:].lstrip("\n")
            for line in header.splitlines():
                if ":" in line:
                    k, _, v = line.partition(":")
                    meta[k.strip().lower()] = v.strip().strip("\"'")

    title = meta.get("title", "")
    if not title:
        for line in body.splitlines():
            stripped = line.strip()
            if stripped.startswith("#"):
                title = stripped.lstrip("#").strip()
                break
    title = (title or slug.replace("-", " ").title())[:120]

    description = meta.get("description", "")
    if not description:
        for line in body.splitlines():
            stripped = line.strip()
            if stripped and not stripped.startswith("#"):
                description = stripped
                break
    description = description[:240]

    modes = _parse_list(meta.get("modes", "")) or ("plan", "execute", "validate")
    services = _parse_list(meta.get("services", ""))
    return Skill(
        slug=slug, scope=scope, title=title, description=description,
        modes=modes, services=services, body=body.strip(), raw=text, editable=editable,
    )


def _dir_for(core: Core, actor: Actor, scope: str) -> Path:
    if scope == "builtin":
        return _BUILTIN_DIR
    root = core.settings.skills_dir
    if scope == "shared":
        return root / "shared"
    return root / "users" / actor.id


def _manages_any_lab(s: Session, actor: Actor) -> bool:
    return s.scalar(
        select(LabAccess.lab_id)
        .where(LabAccess.user_id == actor.id, LabAccess.access.in_(("owner", "supervisor")))
        .limit(1)
    ) is not None


def _skill_caps(core: Core, actor: Actor) -> tuple[bool, bool]:
    from .permissions import effective_permissions

    with core.db.session() as s:
        eff = effective_permissions(s, actor)
        can_shared = eff.allows("skills.manage_shared") and (
            eff.effective_role == "admin" or _manages_any_lab(s, actor)
        )
        return can_shared, eff.allows("skills.manage_personal")


def _can_edit(scope: str, can_shared: bool, can_personal: bool) -> bool:
    if scope == "builtin":
        return False
    if scope == "shared":
        return can_shared
    return can_personal


def _load_file(path: Path, slug: str, scope: str, *, editable: bool) -> Skill | None:
    try:
        if path.is_symlink() or not path.is_file():
            return None
        data = path.read_bytes()
        if len(data) > MAX_BYTES:
            return None
        return parse_markdown(slug, scope, data.decode("utf-8"), editable=editable)
    except (OSError, UnicodeDecodeError):
        return None


def listing(core: Core, actor: Actor, *, mode: str | None = None) -> list[Skill]:
    """List all skills visible to `actor` across builtin, shared, and personal scopes."""
    mode_filter = mode.strip().lower() if mode else None
    can_shared, can_personal = _skill_caps(core, actor)
    out: list[Skill] = []
    for scope in SCOPES:
        if scope == "personal" and not can_personal:
            continue
        folder = _dir_for(core, actor, scope)
        if not folder.is_dir():
            continue
        editable = _can_edit(scope, can_shared, can_personal)
        for path in sorted(folder.glob("*.md")):
            slug = path.stem
            if not SLUG_RX.match(slug):
                continue
            skill = _load_file(path, slug, scope, editable=editable)
            if skill is None:
                continue
            if mode_filter and mode_filter not in skill.modes:
                continue
            out.append(skill)
    return out


def get(core: Core, actor: Actor, scope: str, slug: str) -> Skill:
    _validate_scope(scope)
    validate_slug(slug)
    can_shared, can_personal = _skill_caps(core, actor)
    if scope == "personal" and not can_personal:
        raise NotFound("no such skill")
    path = _dir_for(core, actor, scope) / f"{slug}.md"
    skill = _load_file(path, slug, scope, editable=_can_edit(scope, can_shared, can_personal))
    if skill is None:
        raise NotFound("no such skill")
    return skill


def save(core: Core, actor: Actor, scope: str, slug: str, markdown: str) -> Skill:
    _validate_scope(scope)
    validate_slug(slug)
    if scope == "builtin":
        raise Forbidden("built-in skills are read-only", "readonly_scope")
    can_shared, can_personal = _skill_caps(core, actor)
    if not _can_edit(scope, can_shared, can_personal):
        raise Forbidden("you are not allowed to edit skills in this scope", "forbidden")
    if not isinstance(markdown, str) or not markdown.strip():
        raise Invalid("skill markdown cannot be empty", "empty_skill")
    encoded = markdown.encode("utf-8")
    if len(encoded) > MAX_BYTES:
        raise Invalid(f"skill file exceeds {MAX_BYTES} byte limit", "skill_too_large")

    folder = _dir_for(core, actor, scope)
    folder.mkdir(parents=True, exist_ok=True)
    target = folder / f"{slug}.md"
    mode = 0o600 if scope == "personal" else 0o644
    fd, tmp = tempfile.mkstemp(dir=folder, prefix=f".{slug}.", suffix=".tmp")
    try:
        try:
            os.chmod(tmp, mode)
        except OSError:
            pass
        with os.fdopen(fd, "wb") as fh:
            fh.write(encoded)
        os.replace(tmp, target)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise

    with core.db.session() as s:
        audit.record(core, s, actor, "skill.saved", scope=scope, slug=slug)
    return parse_markdown(slug, scope, markdown, editable=True)


def delete(core: Core, actor: Actor, scope: str, slug: str) -> None:
    _validate_scope(scope)
    validate_slug(slug)
    if scope == "builtin":
        raise Forbidden("built-in skills are read-only", "readonly_scope")
    can_shared, can_personal = _skill_caps(core, actor)
    if not _can_edit(scope, can_shared, can_personal):
        raise Forbidden("you are not allowed to delete skills in this scope", "forbidden")
    target = _dir_for(core, actor, scope) / f"{slug}.md"
    if target.is_symlink() or not target.is_file():
        raise NotFound("no such skill")
    target.unlink()
    with core.db.session() as s:
        audit.record(core, s, actor, "skill.deleted", scope=scope, slug=slug)


def resolve_command(core: Core, actor: Actor, message: str, *, mode: str | None = None) -> tuple[Skill | None, str]:
    """If `message` starts with `/<slug>`, resolve precedence `personal > shared > builtin`.
    Mid-sentence paths like `check /admin/login` never trigger a skill."""
    m = CMD_RX.match((message or "").lstrip())
    if not m:
        return None, message
    slug, rest = m.group(1).lower(), (m.group(2) or "").strip()
    mode_filter = mode.strip().lower() if mode else None
    can_shared, can_personal = _skill_caps(core, actor)
    for scope in ("personal", "shared", "builtin"):
        if scope == "personal" and not can_personal:
            continue
        path = _dir_for(core, actor, scope) / f"{slug}.md"
        skill = _load_file(path, slug, scope, editable=_can_edit(scope, can_shared, can_personal))
        if skill is not None:
            if mode_filter and mode_filter not in skill.modes:
                return None, rest
            return skill, rest
    return None, message


def for_services(core: Core, actor: Actor, service_names: Iterable[str], *, mode: str | None = None) -> list[Skill]:
    """Return deduplicated skills (highest precedence per slug) matching any discovered service."""
    wanted = {str(s).strip().lower() for s in service_names if s}
    if not wanted:
        return []
    items = listing(core, actor) if mode is None else listing(core, actor, mode=mode)
    by_slug: dict[str, Skill] = {}
    for scope in ("builtin", "shared", "personal"):
        for item in items:
            if item.scope == scope and (set(item.services) & wanted):
                by_slug[item.slug] = item
    return sorted(by_slug.values(), key=lambda s: s.slug)
