"""Reading and checking the audit trail (F8, S6)."""
from __future__ import annotations

import json

import pytest
from sqlalchemy import event

from autopwn.db.tables import AuditEvent
from autopwn.services import audit, labs
from autopwn.services.errors import Forbidden, NotFound


@pytest.fixture
def trail(world):
    for lab in ("web", "other"):
        for i in range(3):
            labs.update(world.core, world.actor("root"), lab, {"name": f"{lab} {i}"})
    return world


def test_each_lab_has_its_own_trail(trail):
    def seen(user, lab=None, **kw):
        return [e.lab_id for e in audit.listing(trail.core, trail.actor(user), lab, **kw).items]
    assert seen("sam", "web") == seen("vic", "web") == ["web"] * 3 and len(seen("root")) == 6
    assert seen("root", "web", action="lab.updated", who="root") == ["web"] * 3 and seen("root", who="sam") == []
    with pytest.raises(NotFound):
        seen("sam", "other")
    for who, lab in (("ana", "web"), ("sam", None), ("ana", None)):
        with pytest.raises(Forbidden):
            seen(who, lab)


def test_verify_says_where_it_was_changed(trail):
    assert audit.verify(trail.core, trail.actor("vic")) == audit.Verified(True, None, 6)
    root = trail.actor("root")

    # Simulate a corrupt read while keeping the stored trail append-only.
    def change_actor(entry, context):
        if entry.seq == 4:
            entry.actor = "nobody"

    event.listen(AuditEvent, "load", change_actor)
    try:
        assert audit.verify(trail.core, root) == audit.Verified(False, 4, 6)
    finally:
        event.remove(AuditEvent, "load", change_actor)
    assert audit.verify(trail.core, root) == audit.Verified(True, None, 6)
    with pytest.raises(Forbidden):
        audit.verify(trail.core, trail.actor("ana"))


def test_the_export_carries_the_hashes(trail):
    lines = [json.loads(line) for line in audit.export(trail.core, trail.actor("root"))]
    assert [x["seq"] for x in lines] == list(range(1, 7)) and all(b["prev"] == a["hash"] for a, b in zip(lines, lines[1:], strict=False))
    assert len(list(audit.export(trail.core, trail.actor("sam"), "web"))) == 3
    with pytest.raises(Forbidden):
        audit.export(trail.core, trail.actor("sam"))
