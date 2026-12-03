"""Persist evidence adapter provenance and enforce append-only evidence.

Revision ID: 0006_evidence_provenance_immutability
Revises: 0005_capability_snapshots
"""
from alembic import op
import sqlalchemy as sa

revision = "0006_evidence_provenance_immutability"
down_revision = "0005_capability_snapshots"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    columns = {column["name"] for column in sa.inspect(bind).get_columns("evidence_records")}
    if "adapter_id" not in columns:
        op.add_column("evidence_records", sa.Column("adapter_id", sa.String(120), nullable=True))
    if "adapter_version" not in columns:
        op.add_column("evidence_records", sa.Column("adapter_version", sa.String(40), nullable=True))
    if "normalization_version" not in columns:
        op.add_column("evidence_records", sa.Column("normalization_version", sa.String(40), nullable=True))
    existing_indexes = {index["name"] for index in sa.inspect(bind).get_indexes("evidence_records")}
    for name, column in (("ix_evidence_records_adapter_id", "adapter_id"),
                         ("ix_evidence_records_normalization_version", "normalization_version")):
        if name not in existing_indexes:
            op.create_index(name, "evidence_records", [column])

    dialect = bind.dialect.name
    if dialect == "sqlite":
        op.execute("CREATE TRIGGER evidence_records_no_update BEFORE UPDATE ON evidence_records BEGIN SELECT RAISE(ABORT, 'evidence records are append-only'); END")
        op.execute("CREATE TRIGGER evidence_records_no_delete BEFORE DELETE ON evidence_records BEGIN SELECT RAISE(ABORT, 'evidence records are append-only'); END")
    elif dialect == "postgresql":
        op.execute("CREATE FUNCTION roottrace_reject_evidence_mutation() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'evidence records are append-only'; END; $$")
        op.execute("CREATE TRIGGER evidence_records_no_update BEFORE UPDATE OR DELETE ON evidence_records FOR EACH ROW EXECUTE FUNCTION roottrace_reject_evidence_mutation()")
    else:
        raise RuntimeError(f"database dialect {dialect!r} has no evidence immutability trigger implementation")


def downgrade() -> None:
    dialect = op.get_bind().dialect.name
    if dialect == "sqlite":
        op.execute("DROP TRIGGER IF EXISTS evidence_records_no_delete")
        op.execute("DROP TRIGGER IF EXISTS evidence_records_no_update")
    elif dialect == "postgresql":
        op.execute("DROP TRIGGER IF EXISTS evidence_records_no_update ON evidence_records")
        op.execute("DROP FUNCTION IF EXISTS roottrace_reject_evidence_mutation()")
    op.drop_index("ix_evidence_records_normalization_version", table_name="evidence_records")
    op.drop_index("ix_evidence_records_adapter_id", table_name="evidence_records")
    op.drop_column("evidence_records", "normalization_version")
    op.drop_column("evidence_records", "adapter_version")
    op.drop_column("evidence_records", "adapter_id")
