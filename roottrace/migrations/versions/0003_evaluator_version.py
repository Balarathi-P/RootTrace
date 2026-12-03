"""Persist evaluator implementation version on new investigations.

Revision ID: 0003_evaluator_version
Revises: 0002_execution_lease
"""
from alembic import op
import sqlalchemy as sa

revision = "0003_evaluator_version"
down_revision = "0002_execution_lease"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("investigations", sa.Column("evaluator_version", sa.String(50), nullable=True))


def downgrade() -> None:
    op.drop_column("investigations", "evaluator_version")
