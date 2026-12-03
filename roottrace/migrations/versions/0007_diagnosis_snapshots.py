"""Add immutable evidence snapshot manifests and diagnosis runs.

Revision ID: 0007_diagnosis_snapshots
Revises: 0006_evidence_provenance_immutability
"""
from alembic import op
import sqlalchemy as sa

revision = "0007_diagnosis_snapshots"
down_revision = "0006_evidence_provenance_immutability"
branch_labels = None
depends_on = None


def _append_only_triggers(bind, table: str) -> None:
    if bind.dialect.name == "sqlite":
        op.execute(f"CREATE TRIGGER {table}_no_update BEFORE UPDATE ON {table} BEGIN SELECT RAISE(ABORT, '{table} are append-only'); END")
        op.execute(f"CREATE TRIGGER {table}_no_delete BEFORE DELETE ON {table} BEGIN SELECT RAISE(ABORT, '{table} are append-only'); END")
    elif bind.dialect.name == "postgresql":
        function = f"roottrace_reject_{table}_mutation"
        op.execute(f"CREATE FUNCTION {function}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION '{table} are append-only'; END; $$")
        op.execute(f"CREATE TRIGGER {table}_no_update BEFORE UPDATE OR DELETE ON {table} FOR EACH ROW EXECUTE FUNCTION {function}()")
    else:
        raise RuntimeError(f"database dialect {bind.dialect.name!r} has no snapshot/diagnosis immutability trigger implementation")


def upgrade() -> None:
    bind = op.get_bind()
    op.create_table(
        "evidence_snapshots",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("investigation_id", sa.String(36), sa.ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("application_id", sa.String(36)),
        sa.Column("window_start", sa.DateTime(timezone=True), nullable=False),
        sa.Column("window_end", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("format_version", sa.String(40), nullable=False),
        sa.Column("manifest", sa.JSON(), nullable=False),
        sa.Column("content_hash", sa.String(64), nullable=False),
    )
    op.create_index("ix_evidence_snapshots_investigation_id", "evidence_snapshots", ["investigation_id"])
    op.create_index("ix_evidence_snapshots_application_id", "evidence_snapshots", ["application_id"])
    op.create_index("ix_evidence_snapshots_created_at", "evidence_snapshots", ["created_at"])
    op.create_index("ix_evidence_snapshots_content_hash", "evidence_snapshots", ["content_hash"])
    op.create_table(
        "diagnosis_runs",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("investigation_id", sa.String(36), sa.ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("snapshot_id", sa.String(36), sa.ForeignKey("evidence_snapshots.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("snapshot_hash", sa.String(64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("status", sa.String(20), nullable=False),
        sa.Column("incident_category", sa.String(40), nullable=False),
        sa.Column("analysis_version", sa.String(40), nullable=False),
        sa.Column("algorithm_version", sa.String(40), nullable=False),
        sa.Column("diagnosis_status", sa.String(30), nullable=False),
        sa.Column("data_sufficiency", sa.String(30), nullable=False),
        sa.Column("result", sa.JSON(), nullable=False),
        sa.Column("error_code", sa.String(60)),
    )
    for name, column in (("ix_diagnosis_runs_investigation_id", "investigation_id"),
                         ("ix_diagnosis_runs_snapshot_id", "snapshot_id"),
                         ("ix_diagnosis_runs_created_at", "created_at"),
                         ("ix_diagnosis_runs_status", "status"),
                         ("ix_diagnosis_runs_incident_category", "incident_category"),
                         ("ix_diagnosis_runs_diagnosis_status", "diagnosis_status")):
        op.create_index(name, "diagnosis_runs", [column])
    op.create_index("ix_diagnosis_investigation_created", "diagnosis_runs", ["investigation_id", "created_at"])
    _append_only_triggers(bind, "evidence_snapshots")
    _append_only_triggers(bind, "diagnosis_runs")


def downgrade() -> None:
    bind = op.get_bind()
    for table in ("diagnosis_runs", "evidence_snapshots"):
        if bind.dialect.name == "sqlite":
            op.execute(f"DROP TRIGGER IF EXISTS {table}_no_delete")
            op.execute(f"DROP TRIGGER IF EXISTS {table}_no_update")
        elif bind.dialect.name == "postgresql":
            op.execute(f"DROP TRIGGER IF EXISTS {table}_no_update ON {table}")
            op.execute(f"DROP FUNCTION IF EXISTS roottrace_reject_{table}_mutation()")
    op.drop_index("ix_diagnosis_investigation_created", table_name="diagnosis_runs")
    for name in ("ix_diagnosis_runs_diagnosis_status", "ix_diagnosis_runs_incident_category",
                 "ix_diagnosis_runs_status", "ix_diagnosis_runs_created_at",
                 "ix_diagnosis_runs_snapshot_id", "ix_diagnosis_runs_investigation_id"):
        op.drop_index(name, table_name="diagnosis_runs")
    op.drop_table("diagnosis_runs")
    op.drop_index("ix_evidence_snapshots_created_at", table_name="evidence_snapshots")
    op.drop_index("ix_evidence_snapshots_content_hash", table_name="evidence_snapshots")
    op.drop_index("ix_evidence_snapshots_application_id", table_name="evidence_snapshots")
    op.drop_index("ix_evidence_snapshots_investigation_id", table_name="evidence_snapshots")
    op.drop_table("evidence_snapshots")
