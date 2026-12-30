"""API & CLI tests for F01 bulk CSV slice allocation, rollback, concurrency, and one-time reset."""
from __future__ import annotations

import json
import stat
from pathlib import Path

import pytest
from sqlalchemy import select

from autopwn import cli
from autopwn.db.tables import AgentSession, AuditEvent, LabAccess, User
from autopwn.services import audit, labs, permissions, slices
from autopwn.services.accounts import NewUser
from autopwn.services.errors import Conflict
from tests.services.test_agent import running


def test_bulk_csv_99_valid_1_invalid_rejects_whole_batch_then_applies_atomically(world, client):
    sam_actor = world.actor("sam")
    sam = client("sam")

    # Seed 99 students in lab "web" (plus existing ana, ben -> >100 students).
    lines = ["username,slice"]
    for idx in range(1, 100):
        uname = f"stu{idx:03d}"
        labs.create_student(world.core, sam_actor, "web", NewUser(uname))
        lines.append(f"{uname},10.0.0.{idx + 10}")

    # Row 101 has an out-of-scope IP -> entire batch must be rejected with zero changes.
    bad_csv = "\n".join([*lines, "ana,10.9.9.9"]) + "\n"
    prev_bad = sam.post("/api/labs/web/members/slices/preview", json={"csv": bad_csv})
    assert prev_bad.status_code == 200
    body = prev_bad.json()
    assert body["valid"] is False
    assert body["summary"]["total"] == 100
    assert body["summary"]["valid"] == 99
    assert body["summary"]["errors"] == 1
    bad_row = next(r for r in body["rows"] if r["username"] == "ana")
    assert bad_row["row_number"] == 101 and bad_row["action"] == "error" and bad_row["errors"]

    apply_bad = sam.post(
        "/api/labs/web/members/slices/apply",
        json={"csv": bad_csv, "snapshot_hash": body["snapshot_hash"]},
    )
    assert apply_bad.status_code == 400 and apply_bad.json()["code"] == "invalid_slice_batch"
    # Verify zero students changed.
    with world.core.db.session() as s:
        assert s.get(LabAccess, ("web", "ana")).slice == ["10.0.0.5", "10.0.0.6"]
        u1 = s.scalar(select(User.id).where(User.username == "stu001"))
        assert s.get(LabAccess, ("web", u1)).slice == []

    # Fix row 101 (explicit NONE clears ana to read-only), re-preview, and apply atomically.
    good_csv = "\n".join([*lines, "ANA,NONE"]) + "\n"
    prev_good = sam.post("/api/labs/web/members/slices/preview", json={"csv": good_csv})
    assert prev_good.status_code == 200
    good_body = prev_good.json()
    assert good_body["valid"] is True
    assert good_body["summary"]["changed"] == 100
    assert good_body["summary"]["cleared"] == 1

    apply_good = sam.post(
        "/api/labs/web/members/slices/apply",
        json={"csv": good_csv, "snapshot_hash": good_body["snapshot_hash"]},
    )
    assert apply_good.status_code == 200
    res = apply_good.json()
    assert res["updated"] == 99 and res["cleared"] == 1 and res["unchanged"] == 0

    # Verify DB state: ana cleared, stu001..stu099 updated, ben (unlisted) untouched, "other" lab untouched.
    with world.core.db.session() as s:
        assert s.get(LabAccess, ("web", "ana")).slice == []
        assert s.get(LabAccess, ("web", "ben")).slice == ["10.0.0.0/24"]
        assert s.get(LabAccess, ("other", "zed")).slice == ["10.1.0.0/24"]
        u99 = s.scalar(select(User.id).where(User.username == "stu099"))
        assert s.get(LabAccess, ("web", u99)).slice == ["10.0.0.109"]
        bulk_events = s.scalars(select(AuditEvent).where(AuditEvent.action == "member.slices_bulk_updated")).all()
        assert len(bulk_events) == 1 and bulk_events[0].data["updated"] == 99 and bulk_events[0].data["cleared"] == 1


def test_bulk_csv_reports_all_validation_errors_together(client):
    sam = client("sam")
    csv_text = (
        "username,slice\n"
        "ana,\n"                    # row 2: blank slice error (distinguished from NONE)
        "ANA,10.0.0.5\n"            # row 3: duplicate username after normalization
        "vic,10.0.0.5\n"            # row 4: non-student (viewer)
        "zed,10.0.0.5\n"            # row 5: non-member of "web"
        "ghost,10.0.0.5\n"          # row 6: unknown user
        "ben,10.9.9.9\n"            # row 7: outside lab scope
    )
    r = sam.post("/api/labs/web/members/slices/preview", json={"csv": csv_text})
    assert r.status_code == 200
    data = r.json()
    assert data["valid"] is False and data["summary"]["errors"] == 6
    by_row = {row["row_number"]: row["errors"] for row in data["rows"]}
    assert any("blank slice" in e for e in by_row[2])
    assert any("duplicate" in e for e in by_row[2]) and any("duplicate" in e for e in by_row[3])
    assert any("not student" in e for e in by_row[4])
    assert any("not a member" in e for e in by_row[5])
    assert any("unknown user" in e for e in by_row[6])
    assert any("not in the lab's scope" in e for e in by_row[7])


def test_bulk_csv_rejects_stale_preview_and_revoked_permission_and_rolls_back_mid_write(world, client, monkeypatch):
    sam = client("sam")
    root = client("root")
    csv_text = "username,slice\nana,10.0.0.7\nben,10.0.0.8\n"

    prev = sam.post("/api/labs/web/members/slices/preview", json={"csv": csv_text}).json()
    snap = prev["snapshot_hash"]

    # 1. Concurrent slice edit after preview -> 409 stale_preview, newer edit preserved.
    assert root.put("/api/labs/web/members/ana/slice", json={"slice": ["10.0.0.9"]}).status_code == 200
    stale = sam.post("/api/labs/web/members/slices/apply", json={"csv": csv_text, "snapshot_hash": snap})
    assert stale.status_code == 409 and stale.json()["code"] == "stale_preview"
    with world.core.db.session() as s:
        assert s.get(LabAccess, ("web", "ana")).slice == ["10.0.0.9"]
        assert s.get(LabAccess, ("web", "ben")).slice == ["10.0.0.0/24"]

    # 2. Revoking supervisor permission between preview and apply -> 403 Forbidden.
    prev2 = sam.post("/api/labs/web/members/slices/preview", json={"csv": csv_text}).json()
    permissions.set_user_permission(world.core, world.actor("root"), "sam", "members.manage", effect="deny")
    denied = sam.post("/api/labs/web/members/slices/apply", json={"csv": csv_text, "snapshot_hash": prev2["snapshot_hash"]})
    assert denied.status_code == 403
    permissions.clear_user_permission(world.core, world.actor("root"), "sam", "members.manage")

    # 3. Simulated mid-transaction crash during audit write -> full rollback, zero partial slices or success events.
    before_audit = world.rows(select(AuditEvent.seq))
    real_record = audit.record
    calls = {"n": 0}

    def boom_on_second(*args, **kwargs):
        calls["n"] += 1
        if calls["n"] == 2:
            raise RuntimeError("simulated database failure mid-batch")
        return real_record(*args, **kwargs)

    monkeypatch.setattr(audit, "record", boom_on_second)
    with pytest.raises(RuntimeError, match="simulated database failure"):
        slices.apply_student_slices(world.core, world.actor("sam"), "web", csv_text, prev2["snapshot_hash"])

    with world.core.db.session() as s:
        assert s.get(LabAccess, ("web", "ana")).slice == ["10.0.0.9"]
        assert s.get(LabAccess, ("web", "ben")).slice == ["10.0.0.0/24"]
        assert list(s.scalars(select(AuditEvent.seq))) == before_audit


def test_one_time_global_reset_idempotent_with_verified_backup_and_safe_restore(world, tmp_path):
    root = world.actor("root")
    sam = world.actor("sam")
    sue = world.actor("sue")

    # Put ana in two labs with distinct slices and an active session in "web".
    labs.add_member(world.core, sue, "other", "ana", slice=["10.1.0.5"])
    sid = running(world, "ana", tool="http_request", targets=["10.0.0.5"])

    prev = slices.preview_global_student_slice_reset(world.core)
    assert prev.already_completed is False
    assert prev.total_students == 4
    assert prev.non_empty_students == 4

    backup_file = tmp_path / "pre_reset_slices.json"
    res = slices.apply_global_student_slice_reset(world.core, root, prev.snapshot_hash, backup_file)
    assert res.reset_students == 4 and res.non_empty_cleared == 4 and res.labs_affected == 2
    assert stat.S_IMODE(backup_file.stat().st_mode) == 0o600

    # All students across both labs now have empty slices; active session halted; staff untouched.
    with world.core.db.session() as s:
        assert s.get(LabAccess, ("web", "ana")).slice == []
        assert s.get(LabAccess, ("other", "ana")).slice == []
        assert s.get(LabAccess, ("web", "ben")).slice == []
        assert s.get(LabAccess, ("other", "zed")).slice == []
        assert s.get(LabAccess, ("web", "sam")).access == "supervisor"
        assert s.get(LabAccess, ("web", "vic")).access == "viewer"
        assert s.get(AgentSession, sid).status == "idle"

    # Re-assigning ana in "web" leaves "other" empty, and repeating the reset is permanently refused.
    labs.set_slice(world.core, sam, "web", "ana", ["10.0.0.5"])
    assert slices.preview_global_student_slice_reset(world.core).already_completed is True
    with pytest.raises(Conflict) as exc:
        slices.apply_global_student_slice_reset(world.core, root, prev.snapshot_hash, tmp_path / "again.json")
    assert exc.value.code == "already_reset"
    with world.core.db.session() as s:
        assert s.get(LabAccess, ("web", "ana")).slice == ["10.0.0.5"]
        assert s.get(LabAccess, ("other", "ana")).slice == []

    # Restore refuses to overwrite ana's newer slice in "web" without explicit override.
    with pytest.raises(Conflict) as exc_r:
        slices.restore_student_slices_from_backup(world.core, root, backup_file)
    assert exc_r.value.code == "newer_slices_present"

    # Clear ana's slice again -> clean restore succeeds and restores all 4 original slices.
    labs.set_slice(world.core, sam, "web", "ana", [])
    restored = slices.restore_student_slices_from_backup(world.core, root, backup_file)
    assert restored.restored == 4
    with world.core.db.session() as s:
        assert s.get(LabAccess, ("web", "ana")).slice == ["10.0.0.5", "10.0.0.6"]
        assert s.get(LabAccess, ("other", "ana")).slice == ["10.1.0.5"]


def test_cli_reset_student_slices_end_to_end(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys):
    db_path = tmp_path / "reset_cli.db"
    monkeypatch.setenv("AUTOPWN_DATABASE_URL", f"sqlite:///{db_path}")
    monkeypatch.setenv("AUTOPWN_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("AUTOPWN_SECRET", "s" * 40)
    monkeypatch.setenv("AUTOPWN_ADMIN_PASSWORD", "LongEnoughPass!123")

    assert cli.main(["init", "--admin", "admin"]) == 0
    assert cli.main(["seed-range", "--admin", "admin"]) == 0
    capsys.readouterr()

    assert cli.main(["reset-student-slices", "--preview"]) == 0
    preview = json.loads(capsys.readouterr().out)
    assert preview["already_completed"] is False
    backup = tmp_path / "slices_backup.json"
    assert cli.main([
        "reset-student-slices", "--apply",
        "--snapshot-hash", preview["snapshot_hash"],
        "--backup", str(backup),
    ]) == 0
    applied = json.loads(capsys.readouterr().out)
    assert applied["backup_sha256"] and backup.is_file()

    # Running --apply a second time returns non-zero (already_reset).
    assert cli.main([
        "reset-student-slices", "--apply",
        "--snapshot-hash", preview["snapshot_hash"],
        "--backup", str(tmp_path / "second.json"),
    ]) == 1
    assert "already completed" in capsys.readouterr().err
