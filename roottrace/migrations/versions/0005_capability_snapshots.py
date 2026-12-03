"""Persist immutable application telemetry capability snapshots.

Revision ID: 0005_capability_snapshots
Revises: 0004_applications_topology
"""
from alembic import op
import sqlalchemy as sa

revision = "0005_capability_snapshots"
down_revision = "0004_applications_topology"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    op.create_table(
        "capability_snapshots",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("application_id", sa.String(36), sa.ForeignKey("applications.id", ondelete="CASCADE"), nullable=False),
        sa.Column("discovered_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("discovery_version", sa.String(40), nullable=False),
        sa.Column("normalization_version", sa.String(40), nullable=False),
        sa.Column("observation_start", sa.DateTime(timezone=True)),
        sa.Column("observation_end", sa.DateTime(timezone=True)),
        sa.Column("completeness", sa.String(30), nullable=False),
        sa.Column("capabilities", sa.JSON(), nullable=False),
        sa.Column("providers", sa.JSON(), nullable=False),
        sa.Column("errors", sa.JSON(), nullable=False),
        sa.Column("limitations", sa.JSON(), nullable=False),
    )
    op.create_index("ix_capability_snapshots_application_id", "capability_snapshots", ["application_id"])
    columns = {column["name"] for column in sa.inspect(bind).get_columns("investigations")}
    if "capability_snapshot_id" not in columns:
        op.add_column("investigations", sa.Column("capability_snapshot_id", sa.String(36), nullable=True))
    if "capability_discovery_version" not in columns:
        op.add_column("investigations", sa.Column("capability_discovery_version", sa.String(40), nullable=True))
    if "normalization_version" not in columns:
        op.add_column("investigations", sa.Column("normalization_version", sa.String(40), nullable=True))


def downgrade() -> None:
    op.drop_column("investigations", "normalization_version")
    op.drop_column("investigations", "capability_discovery_version")
    op.drop_column("investigations", "capability_snapshot_id")
    op.drop_index("ix_capability_snapshots_application_id", table_name="capability_snapshots")
    op.drop_table("capability_snapshots")
