"""user permission overrides, message attachments, and audit immutability

Revision ID: 0003
Revises: 0002
Create Date: 2026-12-25

Adds table #30 `user_permission_overrides` (G93), `agent_messages.attachments` JSON/JSONB
column defaulting to `[]` (G97), and PostgreSQL-guarded audit trail hardening (REVOKE +
BEFORE UPDATE OR DELETE trigger on `audit_events`).
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None

_JSON = sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), "postgresql")
_NON_OWNER_ROLES = ("autopwn_worker", "autopwn_beat", "autopwn_agent", "autopwn_proxy", "autopwn_browser")


def _harden_audit_pg() -> None:
    roles_sql = ", ".join(f"'{r}'" for r in _NON_OWNER_ROLES)
    op.execute(f"""
DO $$
DECLARE
    r text;
BEGIN
    FOREACH r IN ARRAY ARRAY[{roles_sql}] LOOP
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = r) THEN
            EXECUTE format('REVOKE UPDATE, DELETE, TRUNCATE ON TABLE public.audit_events FROM %I', r);
            EXECUTE format('REVOKE DELETE, TRUNCATE ON TABLE public.audit_head FROM %I', r);
        END IF;
    END LOOP;
END
$$;
""")
    op.execute("""
CREATE OR REPLACE FUNCTION public.audit_events_immutable()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'audit_events is append-only';
END;
$$;
""")
    op.execute("DROP TRIGGER IF EXISTS trg_audit_events_immutable ON public.audit_events")
    op.execute("""
CREATE TRIGGER trg_audit_events_immutable
    BEFORE UPDATE OR DELETE ON public.audit_events
    FOR EACH ROW EXECUTE FUNCTION public.audit_events_immutable()
""")


def upgrade() -> None:
    op.create_table(
        "user_permission_overrides",
        sa.Column("user_id", sa.String(length=32), nullable=False),
        sa.Column("action", sa.String(length=48), nullable=False),
        sa.Column("effect", sa.String(length=5), nullable=False),
        sa.Column("reason", sa.String(length=280), server_default=sa.text("''"), nullable=False),
        sa.Column("granted_by", sa.String(length=32), nullable=True),
        sa.Column("granted_at", sa.Float(precision=53), nullable=False),
        sa.Column("expires_at", sa.Float(precision=53), nullable=True),
        sa.CheckConstraint("effect IN ('allow', 'deny')", name=op.f("ck_user_permission_overrides_effect")),
        sa.ForeignKeyConstraint(["granted_by"], ["users.id"], name=op.f("fk_user_permission_overrides_granted_by"), ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], name=op.f("fk_user_permission_overrides_user_id"), ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("user_id", "action", name=op.f("pk_user_permission_overrides")),
    )
    op.create_index(op.f("ix_user_permission_overrides_action"), "user_permission_overrides", ["action"], unique=False)
    op.create_index(
        "ix_user_permission_overrides_expires_at",
        "user_permission_overrides",
        ["expires_at"],
        unique=False,
        postgresql_where=sa.text("expires_at IS NOT NULL"),
        sqlite_where=sa.text("expires_at IS NOT NULL"),
    )
    op.add_column(
        "agent_messages",
        sa.Column("attachments", _JSON, server_default=sa.text("'[]'"), nullable=False),
    )
    if op.get_bind().dialect.name == "postgresql":
        _harden_audit_pg()


def downgrade() -> None:
    if op.get_bind().dialect.name == "postgresql":
        op.execute("DROP TRIGGER IF EXISTS trg_audit_events_immutable ON public.audit_events")
        op.execute("DROP FUNCTION IF EXISTS public.audit_events_immutable()")
    with op.batch_alter_table("agent_messages") as batch_op:
        batch_op.drop_column("attachments")
    op.drop_index(
        "ix_user_permission_overrides_expires_at",
        table_name="user_permission_overrides",
        postgresql_where=sa.text("expires_at IS NOT NULL"),
        sqlite_where=sa.text("expires_at IS NOT NULL"),
    )
    op.drop_index(op.f("ix_user_permission_overrides_action"), table_name="user_permission_overrides")
    op.drop_table("user_permission_overrides")
