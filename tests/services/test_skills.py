"""Tests for layered Markdown skills service, validation, RBAC, and /slug command parsing (T13.5.1)."""
from __future__ import annotations

import pytest

from autopwn.services import skills
from autopwn.services.errors import Forbidden, Invalid, NotFound


def test_builtin_skills_load_and_are_read_only(world):
    core = world.core
    ana = world.actor("ana")
    items = skills.listing(core, ana)
    slugs = {s.slug for s in items if s.scope == "builtin"}
    assert {"web-recon", "idor-audit", "auth-session-audit", "cve-triage", "network-baseline", "purple-exercise"} <= slugs

    wr = skills.get(core, ana, "builtin", "web-recon")
    assert wr.title and wr.description and wr.body and not wr.editable

    with pytest.raises(Forbidden):
        skills.save(core, world.actor("root"), "builtin", "web-recon", "# hacked")
    with pytest.raises(Forbidden):
        skills.delete(core, world.actor("root"), "builtin", "web-recon")


def test_slug_validation_and_size_limit(world):
    core = world.core
    ana = world.actor("ana")
    for bad in ("", "../evil", "a/b", "a\\b", "UpperCase", "bad slug", "x" * 50, "\x00abc"):
        with pytest.raises(Invalid) as exc:
            skills.save(core, ana, "personal", bad, "# bad")
        assert exc.value.code == "invalid_slug"

    with pytest.raises(Invalid) as exc:
        skills.save(core, ana, "personal", "too-big", "A" * 20_000)
    assert exc.value.code == "skill_too_large"


def test_shared_and_personal_rbac_isolation_and_precedence(world):
    core = world.core
    admin = world.actor("root")
    ana = world.actor("ana")
    sam = world.actor("sam")
    viewer = world.actor("vic")

    # Student and viewer cannot write shared skills; admin can
    with pytest.raises(Forbidden):
        skills.save(core, ana, "shared", "team-web", "---\ntitle: Team Web\ndescription: Shared guide\n---\nSteps")
    with pytest.raises(Forbidden):
        skills.save(core, viewer, "personal", "vic-skill", "# nope")

    shared = skills.save(
        core, admin, "shared", "web-recon",
        "---\ntitle: Shared Web Recon\ndescription: Custom team recon\nmodes: [plan, execute]\nservices: [http, https]\n---\nUse team recon steps.",
    )
    assert shared.scope == "shared" and shared.title == "Shared Web Recon" and shared.services == ("http", "https")

    # Ana saves personal override of web-recon + private personal skill
    ana_override = skills.save(core, ana, "personal", "web-recon", "# Ana Recon\nPersonal steps.")
    assert ana_override.title == "Ana Recon" and ana_override.editable is True
    skills.save(core, ana, "personal", "ana-secret", "# Ana Secret\nOnly Ana sees this.")

    # Precedence for Ana: personal > shared > builtin
    matched, rest = skills.resolve_command(core, ana, "/web-recon target 10.0.0.5")
    assert matched is not None and matched.scope == "personal" and matched.title == "Ana Recon"
    assert rest == "target 10.0.0.5"

    # Precedence for Sam: shared > builtin (never sees Ana's personal override!)
    matched_sam, _ = skills.resolve_command(core, sam, "/web-recon target 10.0.0.5")
    assert matched_sam is not None and matched_sam.scope == "shared" and matched_sam.title == "Shared Web Recon"

    # Cross-user personal isolation (N2): Sam cannot read, invoke, or delete Ana's personal skill
    with pytest.raises(NotFound):
        skills.get(core, sam, "personal", "ana-secret")
    with pytest.raises(NotFound):
        skills.delete(core, sam, "personal", "ana-secret")
    none_sam, orig = skills.resolve_command(core, sam, "/ana-secret check")
    assert none_sam is None and orig == "/ana-secret check"

    # Mid-sentence paths are NEVER treated as slash commands
    mid, raw = skills.resolve_command(core, ana, "please check /web-recon and /admin/login")
    assert mid is None and raw == "please check /web-recon and /admin/login"

    # Service matching
    http_skills = skills.for_services(core, ana, ["http", "ssh"])
    assert any(s.slug == "web-recon" for s in http_skills)

    # Delete personal override restores shared precedence
    skills.delete(core, ana, "personal", "web-recon")
    matched_after, _ = skills.resolve_command(core, ana, "/web-recon")
    assert matched_after is not None and matched_after.scope == "shared"


def test_supervisor_can_manage_shared_skills_while_viewer_stays_readonly(world):
    core = world.core
    sam = world.actor("sam")
    ana = world.actor("ana")
    viewer = world.actor("vic")

    created = skills.save(
        core, sam, "shared", "purple-playbook",
        "---\ntitle: Purple Playbook\ndescription: Team exercise playbook\n---\nCoordinate with Blue Team.",
    )
    assert created.scope == "shared" and created.editable is True

    # Listed shared skill is editable for supervisor, read-only for student and viewer
    sam_item = next(s for s in skills.listing(core, sam) if s.scope == "shared" and s.slug == "purple-playbook")
    ana_item = next(s for s in skills.listing(core, ana) if s.scope == "shared" and s.slug == "purple-playbook")
    vic_item = next(s for s in skills.listing(core, viewer) if s.scope == "shared" and s.slug == "purple-playbook")
    assert sam_item.editable is True
    assert ana_item.editable is False
    assert vic_item.editable is False

    # Viewer cannot mutate shared or personal skills; student cannot mutate shared skills
    with pytest.raises(Forbidden):
        skills.save(core, viewer, "shared", "purple-playbook", "# blocked")
    with pytest.raises(Forbidden):
        skills.delete(core, viewer, "shared", "purple-playbook")
    with pytest.raises(Forbidden):
        skills.delete(core, ana, "shared", "purple-playbook")

    # Supervisor can update and delete shared skills, but still cannot modify builtin skills
    updated = skills.save(core, sam, "shared", "purple-playbook", "# Purple Playbook v2\nUpdated steps.")
    assert updated.title == "Purple Playbook v2"
    with pytest.raises(Forbidden):
        skills.save(core, sam, "builtin", "web-recon", "# nope")
    skills.delete(core, sam, "shared", "purple-playbook")
    with pytest.raises(NotFound):
        skills.get(core, sam, "shared", "purple-playbook")


def test_skills_respect_permission_overrides_and_settings_skills_dir(world):
    from autopwn.services import permissions

    assert world.core.settings.skills_dir == world.core.settings.data_dir / "skills"
    root, sam, ana = world.actor("root"), world.actor("sam"), world.actor("ana")
    permissions.set_user_permission(world.core, root, "sam", "skills.manage_shared", effect="deny")
    with pytest.raises(Forbidden):
        skills.save(world.core, sam, "shared", "denied-shared", "# nope")
    permissions.clear_user_permission(world.core, root, "sam", "skills.manage_shared")
    assert skills.save(world.core, sam, "shared", "ok-shared", "# ok").editable is True

    permissions.set_user_permission(world.core, root, "ana", "skills.manage_personal", effect="deny")
    with pytest.raises(Forbidden):
        skills.save(world.core, ana, "personal", "denied-personal", "# nope")


def test_supervisor_without_managed_labs_cannot_mutate_shared_skills(world):
    from autopwn.db.tables import User
    from autopwn.services.core import Actor

    core = world.core
    with core.db.session() as s:
        s.add(User(id="orphan-sup", username="orphan-sup", role="supervisor", password_hash="x"))
    orphan = Actor("orphan-sup", "orphan-sup", "supervisor", session_id="login", ip="10.9.9.9")

    with pytest.raises(Forbidden):
        skills.save(core, orphan, "shared", "orphan-skill", "# blocked")
    skills.save(core, world.actor("sam"), "shared", "team-skill", "# allowed")
    item = next(s for s in skills.listing(core, orphan) if s.scope == "shared" and s.slug == "team-skill")
    assert item.editable is False
    with pytest.raises(Forbidden):
        skills.delete(core, orphan, "shared", "team-skill")
