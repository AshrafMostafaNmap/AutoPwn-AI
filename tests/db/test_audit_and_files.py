"""Evidence files named by their hash, and the audit chain."""
from __future__ import annotations

import os
import threading

import pytest
from sqlalchemy import select
from sqlalchemy.exc import DBAPIError

from autopwn.db import audit
from autopwn.db.files import FileStore, Tampered
from autopwn.db.tables import AuditEvent, AuditHead
from autopwn.domain import sha256_bytes


@pytest.fixture
def files(tmp_path):
    return FileStore(tmp_path / "evidence")


def test_content_is_stored_once_under_its_hash(files):
    sha = files.put(b"<nmaprun/>")
    assert sha == sha256_bytes(b"<nmaprun/>") == files.put(b"<nmaprun/>") and files.read(sha) == b"<nmaprun/>"
    assert [p.name for p in files.root.rglob("*") if p.is_file()] == [sha] and files.path(sha).parent.name == sha[:2]


def test_reading_checks_the_hash(files):
    """T4.6."""
    sha = files.put(b"original")
    os.chmod(files.path(sha), 0o644)
    files.path(sha).write_bytes(b"edited")
    with pytest.raises(Tampered):
        files.read(sha)


@pytest.mark.parametrize("name", ["../../etc/passwd", "", "A" * 64, "0" * 63])
def test_only_a_hash_names_a_file(files, name):
    with pytest.raises(ValueError):
        files.read(name)


def _add(db, count):
    for i in range(count):
        with db.session() as s:
            audit.append(s, "scan.requested", actor="ana", lab_id="lab", data={"target": "10.0.0.5", "n": i, "bad": "\x00"})


def _broken(db):
    with db.session() as s:
        return audit.first_broken(s)


def test_an_intact_chain_verifies(db):
    assert _broken(db) is None
    _add(db, 3)
    assert _broken(db) is None


@pytest.mark.parametrize("tamper,where", [
    ("bad_hash", 2),
    ("bad_prev", 2),
    ("gap", 2),
    ("truncated_head", 3),
])
def test_any_change_shows(db, tamper, where):
    _add(db, 1)
    with db.session() as s:
        first = s.get(AuditEvent, 1)
        if tamper == "bad_hash":
            s.add(AuditEvent(seq=2, ts=first.ts + 1, actor="ben", actor_type="user", lab_id="lab",
                             session_id=None, ip="", action="scan.requested", data={}, prev=first.hash, hash="0" * 64))
        elif tamper == "bad_prev":
            s.add(AuditEvent(seq=2, ts=first.ts + 1, actor="ben", actor_type="user", lab_id="lab",
                             session_id=None, ip="", action="scan.requested", data={}, prev="f" * 64, hash="0" * 64))
        elif tamper == "gap":
            s.add(AuditEvent(seq=3, ts=first.ts + 1, actor="ana", actor_type="user", lab_id="lab",
                             session_id=None, ip="", action="scan.requested", data={}, prev=first.hash, hash="0" * 64))
        elif tamper == "truncated_head":
            audit.append(s, "scan.requested", actor="ana", lab_id="lab", data={"n": 2})
            head = s.get(AuditHead, 1)
            head.seq = 3
            head.hash = "e" * 64
    assert _broken(db) == where


def test_emptying_the_trail_shows(db):
    with db.session() as s:
        s.add(AuditHead(id=1, seq=2, hash="a" * 64))
    assert _broken(db) == 1


@pytest.mark.pg
def test_audit_events_trigger_blocks_update_and_delete(pg):
    from sqlalchemy import text

    _add(pg, 1)
    with pytest.raises(DBAPIError, match="append-only"), pg.session() as s:
        s.execute(text("UPDATE audit_events SET actor = 'mallory' WHERE seq = 1"))
    with pytest.raises(DBAPIError, match="append-only"), pg.session() as s:
        s.execute(text("DELETE FROM audit_events WHERE seq = 1"))


def test_an_action_that_fails_leaves_no_entry(db):
    _add(db, 1)
    with pytest.raises(RuntimeError), db.session() as s:
        audit.append(s, "lab.created", actor="ana")
        raise RuntimeError
    _add(db, 1)
    with db.session() as s:
        assert list(s.scalars(select(AuditEvent.seq))) == [1, 2]


def test_the_actor_type_is_known(sqlite):
    with sqlite.session() as s, pytest.raises(ValueError):
        audit.append(s, "x", actor="ana", actor_type="root")


@pytest.mark.pg
def test_writers_at_the_same_time_do_not_fork_the_chain(pg):
    threads = [threading.Thread(target=_add, args=(pg, 10)) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    with pg.session() as s:
        assert list(s.scalars(select(AuditEvent.seq).order_by(AuditEvent.seq))) == list(range(1, 81))
    assert _broken(pg) is None
