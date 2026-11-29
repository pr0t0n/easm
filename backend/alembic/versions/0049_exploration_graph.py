"""Exploration Layer: grafo de exploração (goals/intents/facts/todos/events)
+ estados ricos (blocked_reason em scan_work_items, terminal_reason/
partial_output_ref em work_item_attempts, papéis de evidência em
evidence_artifacts).
"""

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql


revision = "0049_exploration_graph"
down_revision = "0048_scan_state_shards"
branch_labels = None
depends_on = None


def _jsonb():
    return postgresql.JSONB(astext_type=sa.Text())


def upgrade():
    inspector = sa.inspect(op.get_bind())
    tables = set(inspector.get_table_names())

    if "scan_goals" not in tables:
        op.create_table(
            "scan_goals",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("scan_job_id", sa.Integer(), sa.ForeignKey("scan_jobs.id"), nullable=False),
            sa.Column("text", sa.Text(), nullable=False),
            sa.Column("vuln_class", sa.String(length=120), nullable=True),
            sa.Column("acceptance", _jsonb(), nullable=False, server_default="{}"),
            sa.Column("status", sa.String(length=20), nullable=False, server_default="open"),
            sa.Column("source", sa.String(length=20), nullable=False, server_default="invariant"),
            sa.Column("evidence_ref", sa.Text(), nullable=True),
            sa.Column("win_conditions", _jsonb(), nullable=False, server_default="[]"),
            sa.Column("stale_rounds", sa.Integer(), nullable=False, server_default="0"),
            sa.Column("met_at", sa.DateTime(), nullable=True),
            sa.Column("created_at", sa.DateTime(), nullable=False, server_default=sa.func.now()),
            sa.Column("updated_at", sa.DateTime(), nullable=False, server_default=sa.func.now()),
        )
        op.create_index("ix_scan_goals_scan_job_id", "scan_goals", ["scan_job_id"])
        op.create_index("ix_scan_goals_vuln_class", "scan_goals", ["vuln_class"])
        op.create_index("ix_scan_goals_status", "scan_goals", ["status"])
        op.create_index("ix_scan_goals_source", "scan_goals", ["source"])
        op.create_index("ix_scan_goals_created_at", "scan_goals", ["created_at"])

    if "scan_intents" not in tables:
        op.create_table(
            "scan_intents",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("scan_job_id", sa.Integer(), sa.ForeignKey("scan_jobs.id"), nullable=False),
            sa.Column("summary", sa.Text(), nullable=False),
            sa.Column("family_id", sa.String(length=60), nullable=True),
            sa.Column("goal_id", sa.Integer(), sa.ForeignKey("scan_goals.id"), nullable=True),
            sa.Column("surface", _jsonb(), nullable=False, server_default="{}"),
            sa.Column("asset_ids", _jsonb(), nullable=False, server_default="[]"),
            sa.Column("parent_ids", _jsonb(), nullable=False, server_default="[]"),
            sa.Column("state", sa.String(length=20), nullable=False, server_default="open"),
            sa.Column("owner", sa.String(length=120), nullable=True),
            sa.Column("output_conclusion", sa.Text(), nullable=True),
            sa.Column("blocked_reason", sa.String(length=255), nullable=True),
            sa.Column("signature", sa.String(length=500), nullable=False, server_default=""),
            sa.Column("mechanism_key", sa.String(length=255), nullable=False, server_default=""),
            sa.Column("continue_count", sa.Integer(), nullable=False, server_default="0"),
            sa.Column("retry_count", sa.Integer(), nullable=False, server_default="0"),
            sa.Column("planner_round", sa.Integer(), nullable=False, server_default="0"),
            sa.Column("fact_ids", _jsonb(), nullable=False, server_default="[]"),
            sa.Column("metadata", _jsonb(), nullable=False, server_default="{}"),
            sa.Column("created_at", sa.DateTime(), nullable=False, server_default=sa.func.now()),
            sa.Column("updated_at", sa.DateTime(), nullable=False, server_default=sa.func.now()),
        )
        op.create_index("ix_scan_intents_scan_job_id", "scan_intents", ["scan_job_id"])
        op.create_index("ix_scan_intents_family_id", "scan_intents", ["family_id"])
        op.create_index("ix_scan_intents_goal_id", "scan_intents", ["goal_id"])
        op.create_index("ix_scan_intents_state", "scan_intents", ["state"])
        op.create_index("ix_scan_intents_signature", "scan_intents", ["signature"])
        op.create_index("ix_scan_intents_mechanism_key", "scan_intents", ["mechanism_key"])
        op.create_index("ix_scan_intents_created_at", "scan_intents", ["created_at"])
        op.create_index("ix_scan_intents_updated_at", "scan_intents", ["updated_at"])

    if "scan_facts" not in tables:
        op.create_table(
            "scan_facts",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("scan_job_id", sa.Integer(), sa.ForeignKey("scan_jobs.id"), nullable=False),
            sa.Column("intent_id", sa.Integer(), sa.ForeignKey("scan_intents.id"), nullable=True),
            sa.Column("finding_id", sa.Integer(), sa.ForeignKey("findings.id"), nullable=True),
            sa.Column("family_id", sa.String(length=60), nullable=True),
            sa.Column("summary", sa.Text(), nullable=False),
            sa.Column("detail", sa.Text(), nullable=True),
            sa.Column("evidence", sa.Text(), nullable=True),
            sa.Column("confidence", sa.String(length=20), nullable=False, server_default="observed"),
            sa.Column("negative", sa.Boolean(), nullable=False, server_default=sa.false()),
            sa.Column("recheck_count", sa.Integer(), nullable=False, server_default="0"),
            sa.Column("created_at", sa.DateTime(), nullable=False, server_default=sa.func.now()),
        )
        op.create_index("ix_scan_facts_scan_job_id", "scan_facts", ["scan_job_id"])
        op.create_index("ix_scan_facts_intent_id", "scan_facts", ["intent_id"])
        op.create_index("ix_scan_facts_finding_id", "scan_facts", ["finding_id"])
        op.create_index("ix_scan_facts_family_id", "scan_facts", ["family_id"])
        op.create_index("ix_scan_facts_confidence", "scan_facts", ["confidence"])
        op.create_index("ix_scan_facts_negative", "scan_facts", ["negative"])
        op.create_index("ix_scan_facts_created_at", "scan_facts", ["created_at"])

    if "scan_planner_todos" not in tables:
        op.create_table(
            "scan_planner_todos",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("scan_job_id", sa.Integer(), sa.ForeignKey("scan_jobs.id"), nullable=False),
            sa.Column("ordem", sa.Integer(), nullable=False, server_default="0"),
            sa.Column("content", sa.Text(), nullable=False),
            sa.Column("status", sa.String(length=20), nullable=False, server_default="pending"),
            sa.Column("depends_on_fact_ids", _jsonb(), nullable=False, server_default="[]"),
            sa.Column("emitted_intent_id", sa.Integer(), sa.ForeignKey("scan_intents.id"), nullable=True),
            sa.Column("planner_round", sa.Integer(), nullable=False, server_default="0"),
            sa.Column("created_at", sa.DateTime(), nullable=False, server_default=sa.func.now()),
            sa.Column("updated_at", sa.DateTime(), nullable=False, server_default=sa.func.now()),
        )
        op.create_index("ix_scan_planner_todos_scan_job_id", "scan_planner_todos", ["scan_job_id"])
        op.create_index("ix_scan_planner_todos_status", "scan_planner_todos", ["status"])
        op.create_index("ix_scan_planner_todos_emitted_intent_id", "scan_planner_todos", ["emitted_intent_id"])
        op.create_index("ix_scan_planner_todos_created_at", "scan_planner_todos", ["created_at"])

    if "scan_planner_events" not in tables:
        op.create_table(
            "scan_planner_events",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("scan_job_id", sa.Integer(), sa.ForeignKey("scan_jobs.id"), nullable=False),
            sa.Column("kind", sa.String(length=30), nullable=False, server_default="fact"),
            sa.Column("intent_id", sa.Integer(), sa.ForeignKey("scan_intents.id"), nullable=True),
            sa.Column("finding_id", sa.Integer(), sa.ForeignKey("findings.id"), nullable=True),
            sa.Column("detail", sa.Text(), nullable=True),
            sa.Column("fact_ids", _jsonb(), nullable=False, server_default="[]"),
            sa.Column("metadata", _jsonb(), nullable=False, server_default="{}"),
            sa.Column("processed_at", sa.DateTime(), nullable=True),
            sa.Column("created_at", sa.DateTime(), nullable=False, server_default=sa.func.now()),
        )
        op.create_index("ix_scan_planner_events_scan_job_id", "scan_planner_events", ["scan_job_id"])
        op.create_index("ix_scan_planner_events_kind", "scan_planner_events", ["kind"])
        op.create_index("ix_scan_planner_events_intent_id", "scan_planner_events", ["intent_id"])
        op.create_index("ix_scan_planner_events_finding_id", "scan_planner_events", ["finding_id"])
        op.create_index("ix_scan_planner_events_processed_at", "scan_planner_events", ["processed_at"])
        op.create_index("ix_scan_planner_events_created_at", "scan_planner_events", ["created_at"])

    # Colunas novas em tabelas existentes (idempotente).
    if "scan_work_items" in tables:
        cols = {c["name"] for c in inspector.get_columns("scan_work_items")}
        if "blocked_reason" not in cols:
            op.add_column("scan_work_items", sa.Column("blocked_reason", sa.String(length=255), nullable=True))

    if "work_item_attempts" in tables:
        cols = {c["name"] for c in inspector.get_columns("work_item_attempts")}
        if "terminal_reason" not in cols:
            op.add_column("work_item_attempts", sa.Column("terminal_reason", sa.String(length=80), nullable=True))
        if "partial_output_ref" not in cols:
            op.add_column("work_item_attempts", sa.Column("partial_output_ref", sa.Text(), nullable=True))

    if "evidence_artifacts" in tables:
        cols = {c["name"] for c in inspector.get_columns("evidence_artifacts")}
        if "artifact_role" not in cols:
            op.add_column(
                "evidence_artifacts",
                sa.Column("artifact_role", sa.String(length=30), nullable=False, server_default="supporting"),
            )
            op.create_index("ix_evidence_artifacts_artifact_role", "evidence_artifacts", ["artifact_role"])
        if "role_note" not in cols:
            op.add_column("evidence_artifacts", sa.Column("role_note", sa.Text(), nullable=True))
        if "role_order" not in cols:
            op.add_column(
                "evidence_artifacts",
                sa.Column("role_order", sa.Integer(), nullable=False, server_default="0"),
            )


def downgrade():
    inspector = sa.inspect(op.get_bind())
    tables = set(inspector.get_table_names())

    if "evidence_artifacts" in tables:
        cols = {c["name"] for c in inspector.get_columns("evidence_artifacts")}
        if "artifact_role" in cols:
            op.drop_index("ix_evidence_artifacts_artifact_role", table_name="evidence_artifacts")
            op.drop_column("evidence_artifacts", "artifact_role")
        if "role_note" in cols:
            op.drop_column("evidence_artifacts", "role_note")
        if "role_order" in cols:
            op.drop_column("evidence_artifacts", "role_order")

    if "work_item_attempts" in tables:
        cols = {c["name"] for c in inspector.get_columns("work_item_attempts")}
        if "terminal_reason" in cols:
            op.drop_column("work_item_attempts", "terminal_reason")
        if "partial_output_ref" in cols:
            op.drop_column("work_item_attempts", "partial_output_ref")

    if "scan_work_items" in tables:
        cols = {c["name"] for c in inspector.get_columns("scan_work_items")}
        if "blocked_reason" in cols:
            op.drop_column("scan_work_items", "blocked_reason")

    for table in ("scan_planner_events", "scan_planner_todos", "scan_facts", "scan_intents", "scan_goals"):
        if table in tables:
            op.drop_table(table)
