"""Create durable investigation schema.

Revision ID: 0001_initial
Revises:
Create Date: 2026-11-22
"""
from alembic import op
import sqlalchemy as sa

revision = "0001_initial"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table("investigations",
        sa.Column("id", sa.String(36), primary_key=True), sa.Column("incident_id", sa.String(200), nullable=False), sa.Column("title", sa.String(500), nullable=False), sa.Column("service", sa.String(200), nullable=False),
        sa.Column("window_start", sa.DateTime(timezone=True), nullable=False), sa.Column("window_end", sa.DateTime(timezone=True), nullable=False), sa.Column("created_at", sa.DateTime(timezone=True), nullable=False), sa.Column("started_at", sa.DateTime(timezone=True)), sa.Column("completed_at", sa.DateTime(timezone=True)),
        sa.Column("status", sa.String(20), nullable=False), sa.Column("stop_reason", sa.String(40)), sa.Column("assessment_status", sa.String(30), nullable=False), sa.Column("evidence_sufficient", sa.Boolean(), nullable=False), sa.Column("planner_query_count", sa.Integer(), nullable=False), sa.Column("execution_duration_ms", sa.Float()),
        sa.Column("provider_mode", sa.String(20), nullable=False), sa.Column("provider_snapshot", sa.JSON(), nullable=False), sa.Column("hypothesis_set", sa.String(100), nullable=False), sa.Column("hypothesis_version", sa.String(50), nullable=False), sa.Column("result_schema_version", sa.Integer(), nullable=False),
        sa.Column("limits_snapshot", sa.JSON(), nullable=False), sa.Column("recovery_state", sa.String(30)), sa.Column("error_details", sa.Text()), sa.Column("result_snapshot", sa.JSON()))
    for name, column in (("service", "service"), ("created_at", "created_at"), ("status", "status")):
        op.create_index(f"ix_investigations_{name}", "investigations", [column])
    op.create_table("investigation_events",
        sa.Column("id", sa.String(36), primary_key=True), sa.Column("investigation_id", sa.String(36), sa.ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False), sa.Column("sequence", sa.Integer(), nullable=False), sa.Column("event_type", sa.String(60), nullable=False), sa.Column("timestamp", sa.DateTime(timezone=True), nullable=False), sa.Column("payload", sa.JSON(), nullable=False), sa.Column("schema_version", sa.Integer(), nullable=False), sa.UniqueConstraint("investigation_id", "sequence", name="uq_event_sequence"))
    op.create_index("ix_event_investigation_sequence", "investigation_events", ["investigation_id", "sequence"])
    op.create_index("ix_investigation_events_timestamp", "investigation_events", ["timestamp"])
    op.create_table("evidence_records",
        sa.Column("id", sa.String(100), primary_key=True), sa.Column("investigation_id", sa.String(36), sa.ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False), sa.Column("evidence_type", sa.String(50), nullable=False), sa.Column("source_backend", sa.String(80)), sa.Column("query_start", sa.DateTime(timezone=True)), sa.Column("query_end", sa.DateTime(timezone=True)), sa.Column("observed_at", sa.DateTime(timezone=True), nullable=False), sa.Column("state", sa.String(20), nullable=False), sa.Column("normalized_payload", sa.JSON(), nullable=False), sa.Column("backend_identifiers", sa.JSON(), nullable=False), sa.Column("provenance", sa.JSON(), nullable=False), sa.Column("schema_version", sa.Integer(), nullable=False))
    for name, col in (("evidence_type", "evidence_type"), ("source_backend", "source_backend"), ("state", "state")):
        op.create_index(f"ix_evidence_records_{name}", "evidence_records", [col])
    op.create_index("ix_evidence_investigation_type", "evidence_records", ["investigation_id", "evidence_type"])
    op.create_table("hypothesis_assessments",
        sa.Column("id", sa.String(36), primary_key=True), sa.Column("investigation_id", sa.String(36), sa.ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False), sa.Column("hypothesis_id", sa.String(120), nullable=False), sa.Column("hypothesis_set_version", sa.String(50), nullable=False), sa.Column("status", sa.String(30), nullable=False), sa.Column("score", sa.Float(), nullable=False), sa.Column("supported_predictions", sa.JSON(), nullable=False), sa.Column("contradicted_predictions", sa.JSON(), nullable=False), sa.Column("missing_predictions", sa.JSON(), nullable=False), sa.Column("unavailable_predictions", sa.JSON(), nullable=False), sa.Column("evidence_references", sa.JSON(), nullable=False), sa.Column("payload", sa.JSON(), nullable=False), sa.UniqueConstraint("investigation_id", "hypothesis_set_version", "hypothesis_id", name="uq_assessment_version"))
    op.create_index("ix_hypothesis_assessments_hypothesis_id", "hypothesis_assessments", ["hypothesis_id"])
    op.create_table("planner_decisions",
        sa.Column("id", sa.String(36), primary_key=True), sa.Column("investigation_id", sa.String(36), sa.ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False), sa.Column("decision_timestamp", sa.DateTime(timezone=True), nullable=False), sa.Column("decision", sa.JSON(), nullable=False), sa.Column("selected_tool", sa.String(50)), sa.Column("tool_arguments", sa.JSON(), nullable=False), sa.Column("policy_result", sa.JSON()), sa.Column("execution_result", sa.JSON()), sa.Column("retry_count", sa.Integer(), nullable=False))
    op.create_index("ix_decision_investigation_time", "planner_decisions", ["investigation_id", "decision_timestamp"])
    if op.get_bind().dialect.name == "sqlite":
        op.execute("CREATE TRIGGER investigation_events_no_update BEFORE UPDATE ON investigation_events BEGIN SELECT RAISE(ABORT, 'investigation events are append-only'); END")
        op.execute("CREATE TRIGGER investigation_events_no_delete BEFORE DELETE ON investigation_events BEGIN SELECT RAISE(ABORT, 'investigation events are append-only'); END")
    elif op.get_bind().dialect.name == "postgresql":
        op.execute("CREATE FUNCTION roottrace_reject_event_mutation() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'investigation events are append-only'; END; $$")
        op.execute("CREATE TRIGGER investigation_events_no_update BEFORE UPDATE OR DELETE ON investigation_events FOR EACH ROW EXECUTE FUNCTION roottrace_reject_event_mutation()")


def downgrade() -> None:
    if op.get_bind().dialect.name == "sqlite":
        op.execute("DROP TRIGGER IF EXISTS investigation_events_no_delete")
        op.execute("DROP TRIGGER IF EXISTS investigation_events_no_update")
    elif op.get_bind().dialect.name == "postgresql":
        op.execute("DROP TRIGGER IF EXISTS investigation_events_no_update ON investigation_events")
        op.execute("DROP FUNCTION IF EXISTS roottrace_reject_event_mutation()")
    for table in ("planner_decisions", "hypothesis_assessments", "evidence_records", "investigation_events", "investigations"):
        op.drop_table(table)
