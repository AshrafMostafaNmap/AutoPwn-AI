"""Atomic bulk CSV student slice allocation and one-time migration reset (F01)."""
from __future__ import annotations

import csv
import hashlib
import io
import json
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..db.tables import AuditEvent, Lab, LabAccess, User
from ..domain.scope import Scope
from . import audit, labs
from .access import authorize
from .core import Actor, Core
from .errors import Conflict, Invalid

RESET_AUDIT_ACTION = "migration.student_slices_reset_v1"
RESTORE_AUDIT_ACTION = "migration.student_slices_restored_v1"
CLEAR_TOKENS = frozenset({"none", "clear"})
MAX_CSV_BYTES = 1_000_000
MAX_CSV_ROWS = 5_000
_SLICE_SPLIT = re.compile(r"[;|\s,]+")


@dataclass(frozen=True)
class SliceBatchRow:
    row_number: int
    username: str
    user_id: str | None
    current_slice: list[str]
    next_slice: list[str]
    action: str                     # update | clear | unchanged | error
    errors: list[str]
    warning: str = ""


@dataclass(frozen=True)
class SliceBatchSummary:
    total: int
    valid: int
    changed: int
    unchanged: int
    cleared: int
    errors: int


@dataclass(frozen=True)
class SliceBatchPreview:
    valid: bool
    snapshot_hash: str
    rows: list[SliceBatchRow]
    summary: SliceBatchSummary


@dataclass(frozen=True)
class SliceBatchApplyResult:
    updated: int
    cleared: int
    unchanged: int
    snapshot_hash: str


@dataclass(frozen=True)
class LabResetSummary:
    lab_id: str
    lab_name: str
    student_count: int
    non_empty_count: int


@dataclass(frozen=True)
class GlobalResetPreview:
    already_completed: bool
    snapshot_hash: str
    total_students: int
    non_empty_students: int
    labs: list[LabResetSummary]


@dataclass(frozen=True)
class GlobalResetResult:
    snapshot_hash: str
    reset_students: int
    non_empty_cleared: int
    labs_affected: int
    backup_path: str
    backup_sha256: str


@dataclass(frozen=True)
class GlobalRestoreResult:
    restored: int
    unchanged: int
    skipped: int
    backup_sha256: str


def _canonical_json(payload: Any) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"))


def _lab_snapshot_hash(s: Session, lab: Lab) -> str:
    members = s.scalars(
        select(LabAccess)
        .where(LabAccess.lab_id == lab.id, LabAccess.access == "student")
        .order_by(LabAccess.user_id)
    ).all()
    payload = {
        "lab_id": lab.id,
        "scope": lab.scope,
        "students": [[m.user_id, list(m.slice)] for m in members],
    }
    return hashlib.sha256(_canonical_json(payload).encode("utf-8")).hexdigest()


def _parse_csv_rows(csv_text: str) -> list[tuple[int, list[str]]]:
    if len(csv_text.encode("utf-8")) > MAX_CSV_BYTES:
        raise Invalid("CSV file exceeds 1 MB limit", "csv_too_large")
    cleaned = csv_text.lstrip("\ufeff")
    reader = csv.reader(io.StringIO(cleaned))
    header: list[str] | None = None
    data_rows: list[tuple[int, list[str]]] = []
    for line_no, raw in enumerate(reader, start=1):
        if not raw or all(not cell.strip() for cell in raw):
            continue
        if header is None:
            header = [cell.strip().lower() for cell in raw]
            if header != ["username", "slice"]:
                raise Invalid("CSV must start with header 'username,slice'", "invalid_csv_header")
            continue
        data_rows.append((line_no, raw))
        if len(data_rows) > MAX_CSV_ROWS:
            raise Invalid(f"CSV exceeds maximum of {MAX_CSV_ROWS} rows", "csv_too_large")
    if header is None or not data_rows:
        raise Invalid("CSV must contain header 'username,slice' and at least one row", "empty_csv")
    return data_rows


def _parse_slice_cell(lab: Lab, raw_cell: str) -> tuple[list[str], list[str], str]:
    cell = raw_cell.strip()
    if not cell:
        return [], ["blank slice cell — enter IP/CIDR targets or NONE to clear to read-only"], ""
    if cell.lower() in CLEAR_TOKENS:
        return [], [], ""
    tokens = [tok for tok in _SLICE_SPLIT.split(cell) if tok]
    if not tokens:
        return [], ["blank slice cell — enter IP/CIDR targets or NONE to clear to read-only"], ""
    normalized: list[str] = []
    errors: list[str] = []
    inside = Scope(lab.scope.get("in_scope", []))
    for tok in tokens:
        entry = labs._entry(tok)
        decision = inside.check([entry])
        if not decision.allowed:
            errors.append(decision.reason)
        elif entry not in normalized:
            normalized.append(entry)
    warning = ""
    if not errors and normalized:
        eff = Scope(lab.scope.get("in_scope", []), lab.scope.get("out_of_scope", []), normalized)
        if not eff.has_effective_targets():
            warning = "All assigned addresses are currently excluded by lab rules; student will remain read-only."
    return normalized, errors, warning


def _build_preview(s: Session, lab: Lab, csv_text: str) -> SliceBatchPreview:
    parsed = _parse_csv_rows(csv_text)
    dup_lines: dict[str, list[int]] = {}
    for line_no, raw in parsed:
        uname = raw[0].strip().lower() if raw else ""
        if uname:
            dup_lines.setdefault(uname, []).append(line_no)

    users_by_name = (
        {u.username: u for u in s.scalars(select(User).where(User.username.in_(list(dup_lines)))).all()}
        if dup_lines else {}
    )
    members_by_uid = {
        m.user_id: m for m in s.scalars(select(LabAccess).where(LabAccess.lab_id == lab.id)).all()
    }
    rows = [_validate_csv_row(lab, line_no, raw, dup_lines, users_by_name, members_by_uid) for line_no, raw in parsed]
    return SliceBatchPreview(
        valid=all(r.action != "error" for r in rows),
        snapshot_hash=_lab_snapshot_hash(s, lab),
        rows=rows,
        summary=_summarize_rows(rows),
    )


def _summarize_rows(rows: list[SliceBatchRow]) -> SliceBatchSummary:
    error_count = sum(1 for r in rows if r.action == "error")
    return SliceBatchSummary(
        total=len(rows),
        valid=len(rows) - error_count,
        changed=sum(1 for r in rows if r.action in ("update", "clear")),
        unchanged=sum(1 for r in rows if r.action == "unchanged"),
        cleared=sum(1 for r in rows if r.action == "clear"),
        errors=error_count,
    )


def _row_member_errors(
    username: str,
    dup_lines: dict[str, list[int]],
    user: User | None,
    member: LabAccess | None,
) -> list[str]:
    errors: list[str] = []
    if not username:
        return ["username is required"]
    if len(dup_lines.get(username, ())) > 1:
        others = ", ".join(str(n) for n in dup_lines[username])
        errors.append(f"duplicate username '{username}' (rows {others})")
    if user is None:
        errors.append(f"unknown user '{username}'")
    elif member is None:
        errors.append(f"'{username}' is not a member of this lab")
    elif member.access != "student":
        errors.append(f"'{username}' has lab role '{member.access}', not student")
    return errors


def _validate_csv_row(
    lab: Lab,
    line_no: int,
    raw: list[str],
    dup_lines: dict[str, list[int]],
    users_by_name: dict[str, User],
    members_by_uid: dict[str, LabAccess],
) -> SliceBatchRow:
    if len(raw) != 2:
        uname = raw[0].strip().lower() if raw else ""
        return SliceBatchRow(line_no, uname, None, [], [], "error", ["expected exactly 2 columns: username,slice"])
    username = raw[0].strip().lower()
    user = users_by_name.get(username) if username else None
    member = members_by_uid.get(user.id) if user else None
    current_slice = list(member.slice) if member and member.access == "student" else []
    errors = _row_member_errors(username, dup_lines, user, member)
    next_slice, slice_errors, warning = _parse_slice_cell(lab, raw[1])
    errors.extend(slice_errors)
    if errors:
        return SliceBatchRow(line_no, username, user.id if user else None, current_slice, [], "error", errors)
    action = "unchanged" if next_slice == current_slice else ("clear" if not next_slice else "update")
    return SliceBatchRow(line_no, username, user.id if user else None, current_slice, next_slice, action, [], warning)


def preview_student_slices(core: Core, actor: Actor, lab_id: str, csv_text: str) -> SliceBatchPreview:
    """Validate a bulk student slice CSV without modifying any data."""
    with core.db.session() as s:
        lab = authorize(s, actor, "members.manage", lab_id).lab
        return _build_preview(s, lab, csv_text)


def apply_student_slices(
    core: Core,
    actor: Actor,
    lab_id: str,
    csv_text: str,
    snapshot_hash: str,
) -> SliceBatchApplyResult:
    """Atomically apply a validated student slice CSV inside one locked DB transaction."""
    now = core.clock()
    stopped: list[tuple[str, str]] = []
    expired = 0
    with core.db.session() as s:
        authorize(s, actor, "members.manage", lab_id)
        lab = s.scalars(select(Lab).where(Lab.id == lab_id).with_for_update()).one()
        locked_students = s.scalars(
            select(LabAccess)
            .where(LabAccess.lab_id == lab_id, LabAccess.access == "student")
            .order_by(LabAccess.user_id)
            .with_for_update()
        ).all()
        if _lab_snapshot_hash(s, lab) != snapshot_hash:
            raise Conflict("lab scope or student memberships changed since preview; preview again", "stale_preview")
        preview = _build_preview(s, lab, csv_text)
        if not preview.valid:
            raise Invalid(
                f"slice batch contains {preview.summary.errors} error(s); fix all rows before applying",
                "invalid_slice_batch",
            )
        by_uid = {m.user_id: m for m in locked_students}
        updated, cleared, unchanged = 0, 0, 0
        for row in preview.rows:
            if row.action == "unchanged":
                unchanged += 1
                continue
            member = by_uid[row.user_id]
            before = list(member.slice)
            had_targets = Scope(lab.scope.get("in_scope", []), lab.scope.get("out_of_scope", []), before).has_effective_targets()
            has_targets = Scope(lab.scope.get("in_scope", []), lab.scope.get("out_of_scope", []), row.next_slice).has_effective_targets()
            member.slice = list(row.next_slice)
            if had_targets and not has_targets:
                stats = labs.halt_member_activity(s, lab.id, member.user_id, now, reason="target slice cleared")
                stopped.extend((member.user_id, sid) for sid in stats.stopped_sids)
                expired += stats.expired_approvals
            audit.record(
                core, s, actor, "member.slice", lab.id,
                user=row.username, before=before, after=member.slice, bulk=True,
            )
            if row.action == "clear":
                cleared += 1
            else:
                updated += 1
        if updated or cleared:
            audit.record(
                core, s, actor, "member.slices_bulk_updated", lab.id,
                updated=updated, cleared=cleared, unchanged=unchanged, snapshot_hash=snapshot_hash,
            )
        s.flush()
        new_hash = _lab_snapshot_hash(s, lab)
    labs.publish_halt_events(core, lab_id, stopped, expired)
    return SliceBatchApplyResult(updated=updated, cleared=cleared, unchanged=unchanged, snapshot_hash=new_hash)


# ── one-time global student slice reset & verified restore ──

def _global_snapshot(s: Session) -> tuple[str, list[dict[str, Any]], list[LabResetSummary]]:
    rows = s.execute(
        select(LabAccess, Lab.name, User.username)
        .join(Lab, Lab.id == LabAccess.lab_id)
        .join(User, User.id == LabAccess.user_id)
        .where(LabAccess.access == "student")
        .order_by(LabAccess.lab_id, LabAccess.user_id)
    ).all()
    entries: list[dict[str, Any]] = []
    by_lab: dict[str, list[Any]] = {}
    for member, lab_name, username in rows:
        entry = {
            "lab_id": member.lab_id,
            "lab_name": lab_name,
            "user_id": member.user_id,
            "username": username,
            "slice": list(member.slice),
        }
        entries.append(entry)
        by_lab.setdefault(member.lab_id, [lab_name, 0, 0])
        by_lab[member.lab_id][1] += 1
        if member.slice:
            by_lab[member.lab_id][2] += 1
    digest = hashlib.sha256(_canonical_json(entries).encode("utf-8")).hexdigest()
    summaries = [
        LabResetSummary(lab_id=lid, lab_name=vals[0], student_count=vals[1], non_empty_count=vals[2])
        for lid, vals in sorted(by_lab.items())
    ]
    return digest, entries, summaries


def _reset_already_completed(s: Session) -> bool:
    return s.scalar(
        select(AuditEvent.seq).where(AuditEvent.action == RESET_AUDIT_ACTION).limit(1)
    ) is not None


def _write_protected_backup(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    raw = json.dumps(payload, indent=2, sort_keys=True).encode("utf-8")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, raw)
    finally:
        os.close(fd)
    os.replace(tmp, path)
    os.chmod(path, 0o600)


def preview_global_student_slice_reset(core: Core) -> GlobalResetPreview:
    """Inspect all student memberships across labs before running the one-time reset."""
    with core.db.session() as s:
        done = _reset_already_completed(s)
        digest, entries, summaries = _global_snapshot(s)
        non_empty = sum(1 for e in entries if e["slice"])
        return GlobalResetPreview(
            already_completed=done,
            snapshot_hash=digest,
            total_students=len(entries),
            non_empty_students=non_empty,
            labs=summaries,
        )


def apply_global_student_slice_reset(
    core: Core,
    actor: Actor,
    snapshot_hash: str,
    backup_path: Path,
) -> GlobalResetResult:
    """One-time reset of every student's slice across all labs, guarded permanently by audit_events."""
    now = core.clock()
    halt_by_lab: dict[str, tuple[list[tuple[str, str]], int]] = {}
    with core.db.session() as s:
        if _reset_already_completed(s):
            raise Conflict("one-time student slice reset was already completed", "already_reset")
        s.scalars(select(Lab).order_by(Lab.id).with_for_update()).all()
        locked_rows = s.scalars(
            select(LabAccess)
            .where(LabAccess.access == "student")
            .order_by(LabAccess.lab_id, LabAccess.user_id)
            .with_for_update()
        ).all()
        current_hash, entries, summaries = _global_snapshot(s)
        if current_hash != snapshot_hash:
            raise Conflict("student memberships changed since preview; run --preview again", "stale_preview")

        entries_sha = hashlib.sha256(_canonical_json(entries).encode("utf-8")).hexdigest()
        backup_payload = {
            "version": 1,
            "created_at": now,
            "snapshot_hash": snapshot_hash,
            "entries_sha256": entries_sha,
            "entries": entries,
        }
        _write_protected_backup(backup_path, backup_payload)

        non_empty_cleared = 0
        for row in locked_rows:
            if row.slice:
                non_empty_cleared += 1
            row.slice = []
            stats = labs.halt_member_activity(s, row.lab_id, row.user_id, now, reason="one-time student slice reset")
            stopped_list, exp = halt_by_lab.get(row.lab_id, ([], 0))
            stopped_list.extend((row.user_id, sid) for sid in stats.stopped_sids)
            halt_by_lab[row.lab_id] = (stopped_list, exp + stats.expired_approvals)

        audit.record(
            core, s, actor, RESET_AUDIT_ACTION, None,
            snapshot_hash=snapshot_hash,
            reset_students=len(locked_rows),
            non_empty_cleared=non_empty_cleared,
            labs_affected=len(summaries),
            backup_sha256=entries_sha,
        )
        s.flush()
    for lid, (stopped, expired) in halt_by_lab.items():
        labs.publish_halt_events(core, lid, stopped, expired)
    return GlobalResetResult(
        snapshot_hash=snapshot_hash,
        reset_students=len(locked_rows),
        non_empty_cleared=non_empty_cleared,
        labs_affected=len(summaries),
        backup_path=str(backup_path),
        backup_sha256=entries_sha,
    )


def _load_verified_backup(backup_path: Path) -> tuple[list[dict[str, Any]], str]:
    try:
        payload = json.loads(backup_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise Invalid(f"could not read backup file: {exc}", "invalid_backup") from None
    entries = payload.get("entries")
    expected_sha = str(payload.get("entries_sha256") or "")
    if not isinstance(entries, list) or not expected_sha:
        raise Invalid("backup file is missing entries or checksum", "invalid_backup")
    actual_sha = hashlib.sha256(_canonical_json(entries).encode("utf-8")).hexdigest()
    if actual_sha != expected_sha:
        raise Conflict("backup checksum verification failed", "backup_corrupt")
    return entries, actual_sha


def restore_student_slices_from_backup(
    core: Core,
    actor: Actor,
    backup_path: Path,
    *,
    allow_overwrite_newer: bool = False,
) -> GlobalRestoreResult:
    """Restore student slices from a verified backup without overwriting newer allocations by default."""
    entries, actual_sha = _load_verified_backup(backup_path)
    restored, unchanged, skipped = 0, 0, 0
    with core.db.session() as s:
        conflicts: list[str] = []
        planned: list[tuple[Lab, LabAccess, list[str], str]] = []
        for item in entries:
            lab = s.get(Lab, item["lab_id"])
            row = s.scalars(
                select(LabAccess)
                .where(LabAccess.lab_id == item["lab_id"], LabAccess.user_id == item["user_id"])
                .with_for_update()
            ).one_or_none()
            if lab is None or row is None or row.access != "student":
                skipped += 1
                continue
            target_slice = labs._slice(lab, item.get("slice") or [])
            if list(row.slice) == target_slice:
                unchanged += 1
            elif list(row.slice) and not allow_overwrite_newer:
                conflicts.append(f"{item['username']}@{lab.id}")
            else:
                planned.append((lab, row, target_slice, str(item.get("username") or row.user_id)))
        if conflicts:
            raise Conflict(
                f"refusing to overwrite newer student slices ({', '.join(conflicts[:5])}); review before forcing",
                "newer_slices_present",
            )
        for lab, row, target_slice, uname in planned:
            before = list(row.slice)
            row.slice = target_slice
            audit.record(
                core, s, actor, "member.slice", lab.id,
                user=uname, before=before, after=row.slice, restored=True,
            )
            restored += 1
        audit.record(
            core, s, actor, RESTORE_AUDIT_ACTION, None,
            restored=restored, unchanged=unchanged, skipped=skipped, backup_sha256=actual_sha,
        )
    return GlobalRestoreResult(restored=restored, unchanged=unchanged, skipped=skipped, backup_sha256=actual_sha)
