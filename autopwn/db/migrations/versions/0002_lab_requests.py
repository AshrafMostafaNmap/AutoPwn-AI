"""lab requests

Revision ID: 0002
Revises: 0001
Create Date: 2026-12-17

The one additive migration beyond 0001: a student's request to join a lab, which an admin
approves (creating a lab_access row) or rejects. A lab_access row still means membership;
a request grants nothing by itself. See docs/architecture/02-data.md.
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = '0002'
down_revision = '0001'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table('lab_requests',
    sa.Column('lab_id', sa.String(length=32), nullable=False),
    sa.Column('user_id', sa.String(length=32), nullable=False),
    sa.Column('status', sa.String(length=10), nullable=False),
    sa.Column('note', sa.String(length=280), nullable=False),
    sa.Column('requested_at', sa.Float(precision=53), nullable=False),
    sa.Column('decided_by', sa.Text(), nullable=False),
    sa.Column('decided_at', sa.Float(precision=53), nullable=True),
    sa.CheckConstraint("status IN ('pending', 'approved', 'rejected')", name=op.f('ck_lab_requests_status')),
    sa.ForeignKeyConstraint(['lab_id'], ['labs.id'], name=op.f('fk_lab_requests_lab_id'), ondelete='CASCADE'),
    sa.ForeignKeyConstraint(['user_id'], ['users.id'], name=op.f('fk_lab_requests_user_id'), ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('lab_id', 'user_id', name=op.f('pk_lab_requests'))
    )
    op.create_index(op.f('ix_lab_requests_user_id'), 'lab_requests', ['user_id'], unique=False)


def downgrade() -> None:
    op.drop_index(op.f('ix_lab_requests_user_id'), table_name='lab_requests')
    op.drop_table('lab_requests')
