"""Add execution ownership and heartbeat lease for safe restart recovery.

Revision ID: 0002_execution_lease
Revises: 0001_initial
Create Date: 2026-11-22
"""
from alembic import op
import sqlalchemy as sa

revision = "0002_execution_lease"
down_revision = "0001_initial"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("investigations", sa.Column("execution_owner", sa.String(36), nullable=True))
    op.add_column("investigations", sa.Column("heartbeat_at", sa.DateTime(timezone=True), nullable=True))
    op.create_index("ix_investigations_execution_owner", "investigations", ["execution_owner"])
    op.create_index("ix_investigations_heartbeat_at", "investigations", ["heartbeat_at"])


def downgrade() -> None:
    op.drop_index("ix_investigations_heartbeat_at", table_name="investigations")
    op.drop_index("ix_investigations_execution_owner", table_name="investigations")
    op.drop_column("investigations", "heartbeat_at")
    op.drop_column("investigations", "execution_owner")
