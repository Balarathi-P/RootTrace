"""Add application registry and immutable topology snapshots.

Revision ID: 0004_applications_topology
Revises: 0003_evaluator_version
"""
from alembic import op
import sqlalchemy as sa

revision = "0004_applications_topology"
down_revision = "0003_evaluator_version"
branch_labels = None
depends_on = None

def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    tables = set(inspector.get_table_names())
    if "applications" not in tables:
        op.create_table("applications",
        sa.Column("id", sa.String(36), primary_key=True), sa.Column("name", sa.String(200), nullable=False),
        sa.Column("description", sa.Text()), sa.Column("environment", sa.String(40)),
        sa.Column("service_namespace", sa.String(200)), sa.Column("provider_config_ref", sa.String(80), nullable=False),
        sa.Column("enabled_signals", sa.JSON(), nullable=False), sa.Column("active", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False), sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False))
    if "configured_application_services" not in tables:
        op.create_table("configured_application_services",
        sa.Column("id", sa.String(36), primary_key=True), sa.Column("application_id", sa.String(36), sa.ForeignKey("applications.id", ondelete="CASCADE"), nullable=False),
        sa.Column("service_name", sa.String(200), nullable=False), sa.Column("service_namespace", sa.String(200)),
        sa.Column("description", sa.Text()), sa.Column("owner", sa.String(200)),
        sa.UniqueConstraint("application_id", "service_name", "service_namespace", name="uq_app_service_identity"))
    if "ix_configured_application_services_application_id" not in {x["name"] for x in sa.inspect(bind).get_indexes("configured_application_services")}:
        op.create_index("ix_configured_application_services_application_id", "configured_application_services", ["application_id"])
    if "topology_snapshots" not in tables:
        op.create_table("topology_snapshots",
        sa.Column("id", sa.String(36), primary_key=True), sa.Column("application_id", sa.String(36), sa.ForeignKey("applications.id", ondelete="CASCADE"), nullable=False),
        sa.Column("discovered_at", sa.DateTime(timezone=True), nullable=False), sa.Column("query_start", sa.DateTime(timezone=True), nullable=False),
        sa.Column("query_end", sa.DateTime(timezone=True), nullable=False), sa.Column("source_provider", sa.String(80), nullable=False),
        sa.Column("completeness", sa.String(30), nullable=False), sa.Column("services", sa.JSON(), nullable=False),
        sa.Column("dependencies", sa.JSON(), nullable=False), sa.Column("errors", sa.JSON(), nullable=False), sa.Column("provenance", sa.JSON(), nullable=False))
    if "ix_topology_snapshots_application_id" not in {x["name"] for x in sa.inspect(bind).get_indexes("topology_snapshots")}:
        op.create_index("ix_topology_snapshots_application_id", "topology_snapshots", ["application_id"])
    # Plain nullable columns avoid rebuilding investigations: its event table
    # has append-only triggers that intentionally reject DROP TABLE.
    columns = {x["name"] for x in sa.inspect(bind).get_columns("investigations")}
    if "application_id" not in columns: op.add_column("investigations", sa.Column("application_id", sa.String(36), nullable=True))
    if "service_namespace" not in columns: op.add_column("investigations", sa.Column("service_namespace", sa.String(200), nullable=True))
    if "provider_config_ref" not in columns: op.add_column("investigations", sa.Column("provider_config_ref", sa.String(80), nullable=True))
    if "ix_investigations_application_id" not in {x["name"] for x in sa.inspect(bind).get_indexes("investigations")}:
        op.create_index("ix_investigations_application_id", "investigations", ["application_id"])

def downgrade() -> None:
    op.drop_index("ix_investigations_application_id", table_name="investigations")
    op.drop_column("investigations", "provider_config_ref")
    op.drop_column("investigations", "service_namespace")
    op.drop_column("investigations", "application_id")
    op.drop_index("ix_topology_snapshots_application_id", table_name="topology_snapshots")
    op.drop_table("topology_snapshots")
    op.drop_index("ix_configured_application_services_application_id", table_name="configured_application_services")
    op.drop_table("configured_application_services")
    op.drop_table("applications")
