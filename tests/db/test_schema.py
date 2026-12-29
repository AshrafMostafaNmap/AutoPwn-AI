from __future__ import annotations

import pytest
from alembic import command
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.exc import IntegrityError

from autopwn.db import Database
from autopwn.db.tables import AgentMessage, AgentSession, AuditHead, Base, Lab, ToolRun, User


def _drift(db):
    """SQLite cannot report DESC indexes, so there only their names are compared. PostgreSQL compares everything."""
    if db.engine.dialect.name == "postgresql":
        return db.drift()
    found = {i["name"] for t in Base.metadata.tables for i in inspect(db.engine).get_indexes(t)}
    wanted = {i.name for t in Base.metadata.tables.values() for i in t.indexes}
    return [d for d in db.drift() if "index" not in str(d[0])] + sorted(found ^ wanted)


def test_there_are_30_tables_and_the_migration_makes_exactly_them(db):
    assert len(Base.metadata.tables) == 30
    assert set(inspect(db.engine).get_table_names()) == {*Base.metadata.tables, "alembic_version"}
    assert _drift(db) == []


def test_0003_roundtrip_and_constraints(sqlite):
    with sqlite.engine.begin() as conn:
        cfg = sqlite._alembic()
        cfg.attributes["connection"] = conn
        command.downgrade(cfg, "0002")
    assert "user_permission_overrides" not in inspect(sqlite.engine).get_table_names()
    assert "attachments" not in {c["name"] for c in inspect(sqlite.engine).get_columns("agent_messages")}

    sqlite.migrate("head")
    assert "user_permission_overrides" in inspect(sqlite.engine).get_table_names()
    assert "attachments" in {c["name"] for c in inspect(sqlite.engine).get_columns("agent_messages")}
    assert _drift(sqlite) == []

    # Check indexes on user_permission_overrides
    idx_names = {i["name"] for i in inspect(sqlite.engine).get_indexes("user_permission_overrides")}
    assert {"ix_user_permission_overrides_action", "ix_user_permission_overrides_expires_at"} <= idx_names

    # agent_messages.attachments defaults to [] via raw SQL insert omitting attachments
    with sqlite.session() as s:
        u = User(username="u1", role="admin", password_hash="h")
        s.add(u)
        s.flush()
        lab = Lab(name="lab1", owner_id=u.id)
        s.add(lab)
        s.flush()
        sess = AgentSession(lab_id=lab.id, owner_id=u.id)
        s.add(sess)
        s.flush()
        s.execute(text(
            "INSERT INTO agent_messages (session_id, role, content, tool_calls, tokens_in, tokens_out, created_at) "
            "VALUES (:sid, 'user', 'hi', '[]', 0, 0, 1.0)"
        ), {"sid": sess.id})
        s.flush()
        msg = s.query(AgentMessage).one()
        assert msg.attachments == []
        # user_permission_overrides effect CHECK constraint rejects invalid values
        with pytest.raises(IntegrityError):
            s.execute(text(
                "INSERT INTO user_permission_overrides (user_id, action, effect, granted_at) "
                "VALUES (:uid, 'chat.send', 'maybe', 1.0)"
            ), {"uid": u.id})
            s.flush()

    # user_permission_overrides FK ON DELETE SET NULL on granted_by and ON DELETE CASCADE on user_id
    with sqlite.session() as s:
        u1 = User(username="target", role="student", password_hash="h")
        u2 = User(username="granter", role="admin", password_hash="h")
        s.add_all([u1, u2])
        s.flush()
        s.execute(text(
            "INSERT INTO user_permission_overrides (user_id, action, effect, granted_by, granted_at) "
            "VALUES (:uid, 'tools.web', 'allow', :gid, 10.0)"
        ), {"uid": u1.id, "gid": u2.id})
        s.flush()
        assert s.execute(text(
            "SELECT reason FROM user_permission_overrides WHERE user_id = :uid"
        ), {"uid": u1.id}).scalar_one() == ""
        s.delete(u2)
        s.flush()
        assert s.execute(text(
            "SELECT granted_by FROM user_permission_overrides WHERE user_id = :uid"
        ), {"uid": u1.id}).scalar_one() is None
        s.delete(u1)
        s.flush()
        assert s.execute(text("SELECT count(*) FROM user_permission_overrides WHERE user_id = :uid"),
                         {"uid": u1.id}).scalar_one() == 0

    # ck_tool_runs_klass rejects 'explore'
    with pytest.raises(IntegrityError), sqlite.session() as s:
        u = s.query(User).first()
        lab = s.query(Lab).first()
        s.add(ToolRun(lab_id=lab.id, owner_id=u.id, tool="browser_session", klass="explore"))
        s.flush()


def test_migrating_twice_changes_nothing(db):
    db.migrate()
    assert _drift(db) == []


def test_a_path_with_a_percent_sign_works(tmp_path):
    folder = tmp_path / "100%40 done"
    folder.mkdir()
    db = Database.open(folder / "a.db", migrate=True)
    assert _drift(db) == []
    db.close()


def test_constraints_are_enforced(db):
    with pytest.raises(IntegrityError), db.session() as s:
        s.add(User(username="x", role="root", password_hash="h"))
    with pytest.raises(IntegrityError), db.session() as s:
        s.add(Lab(name="x", owner_id="nobody"))
    with pytest.raises(IntegrityError), db.session() as s:
        s.add(AuditHead(id=2))


def test_an_empty_json_column_is_null(db):
    """Otherwise `authorization IS NULL` would miss labs that have none."""
    with db.session() as s:
        u = User(username="a", role="admin", password_hash="h")
        s.add(u)
        s.flush()
        s.add(Lab(name="l", owner_id=u.id, authorization=None))
    with db.session() as s:
        assert s.scalar(text("SELECT count(*) FROM labs WHERE \"authorization\" IS NULL")) == 1


def test_a_failed_unit_of_work_leaves_nothing(db):
    with pytest.raises(RuntimeError), db.session() as s:
        s.add(User(username="a", role="admin", password_hash="h"))
        s.flush()
        raise RuntimeError("boom")
    with db.session() as s:
        assert s.query(User).count() == 0


def test_postgres_connections_are_checked_before_use():
    db = Database.open("postgresql+psycopg://u@127.0.0.1:1/none")
    assert db.engine.pool._pre_ping and db.engine.pool.size() == 5
    db.close()
    assert create_engine("sqlite://")
