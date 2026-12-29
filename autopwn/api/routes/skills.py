"""HTTP routes for pluggable Markdown skills (P13.5, T13.5.2)."""
from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, File, UploadFile

from ...services import skills as skills_svc
from ...services.errors import Invalid
from ..deps import CoreDep, User
from ..schemas import SkillDetail, SkillSummary, SkillWrite

router = APIRouter(prefix="/skills", tags=["skills"])


def _summary(s: skills_svc.Skill) -> SkillSummary:
    return SkillSummary(
        slug=s.slug, scope=s.scope, title=s.title, description=s.description,
        modes=list(s.modes), services=list(s.services), editable=s.editable,
    )


def _detail(s: skills_svc.Skill) -> SkillDetail:
    return SkillDetail(
        slug=s.slug, scope=s.scope, title=s.title, description=s.description,
        modes=list(s.modes), services=list(s.services), editable=s.editable,
        body=s.body, raw=s.raw,
    )


@router.get("")
def list_skills(core: CoreDep, user: User) -> list[SkillSummary]:
    return [_summary(s) for s in skills_svc.listing(core, user)]


@router.get("/{scope}/{slug}")
def get_skill(scope: str, slug: str, core: CoreDep, user: User) -> SkillDetail:
    return _detail(skills_svc.get(core, user, scope, slug))


@router.put("/{scope}/{slug}")
def save_skill(scope: str, slug: str, body: SkillWrite, core: CoreDep, user: User) -> SkillDetail:
    return _detail(skills_svc.save(core, user, scope, slug, body.markdown))


@router.post("/{scope}/upload", status_code=201)
def upload_skill(scope: str, core: CoreDep, user: User, file: Annotated[UploadFile, File()]) -> SkillDetail:
    name = (file.filename or "").strip()
    if "/" in name or "\\" in name or ".." in name or not name.lower().endswith(".md"):
        raise Invalid("upload a .md file whose name is a valid lowercase slug", "invalid_slug")
    slug = name[:-3].lower()
    skills_svc.validate_slug(slug)
    raw_bytes = file.file.read(skills_svc.MAX_BYTES + 1)
    if len(raw_bytes) > skills_svc.MAX_BYTES:
        raise Invalid(f"skill file exceeds {skills_svc.MAX_BYTES} byte limit", "skill_too_large")
    try:
        markdown = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        raise Invalid("skill file must be valid UTF-8 Markdown", "invalid_encoding") from None
    return _detail(skills_svc.save(core, user, scope, slug, markdown))


@router.delete("/{scope}/{slug}", status_code=204)
def delete_skill(scope: str, slug: str, core: CoreDep, user: User) -> None:
    skills_svc.delete(core, user, scope, slug)
