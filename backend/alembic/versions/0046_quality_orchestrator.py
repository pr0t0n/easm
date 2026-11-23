from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql


revision = "0046_quality_orchestrator"
down_revision = "0045_family_skill_packs"
branch_labels = None
depends_on = None


def upgrade():
    inspector = sa.inspect(op.get_bind())
    existing_tables = set(inspector.get_table_names())

    # 1) colunas de retro-feed nos packs
    if "family_skill_packs" in existing_tables:
        existing_cols = {c["name"] for c in inspector.get_columns("family_skill_packs")}
        for col, typ in (
            ("precision", sa.Float()),
            ("outcomes_validated", sa.Integer()),
            ("fp_events", sa.Integer()),
        ):
            if col not in existing_cols:
                op.add_column("family_skill_packs", sa.Column(col, typ, nullable=False, server_default="0"))

    # 2) propostas de policy (mudança NUNCA auto-aplicada)
    if "policy_proposals" not in existing_tables:
        op.create_table(
            "policy_proposals",
            sa.Column("id", sa.Integer(), nullable=False),
            sa.Column("family", sa.String(length=60), nullable=False),
            sa.Column("kind", sa.String(length=40), nullable=False),
            sa.Column("current_value", sa.Text(), nullable=False),
            sa.Column("proposed_value", sa.Text(), nullable=False),
            sa.Column("reason", sa.Text(), nullable=False),
            sa.Column("status", sa.String(length=20), nullable=False),
            sa.Column("created_at", sa.DateTime(), nullable=False),
            sa.Column("resolved_at", sa.DateTime(), nullable=True),
            sa.PrimaryKeyConstraint("id"),
        )
        op.create_index("ix_policy_proposals_family", "policy_proposals", ["family"])
        op.create_index("ix_policy_proposals_status", "policy_proposals", ["status"])

    # 3) calibração de limiares JEV por question_id
    if "jev_question_calibration" not in existing_tables:
        op.create_table(
            "jev_question_calibration",
            sa.Column("question_id", sa.String(length=120), nullable=False),
            sa.Column("recommended_threshold", sa.Float(), nullable=False),
            sa.Column("concordance", sa.Float(), nullable=False),
            sa.Column("samples", sa.Integer(), nullable=False),
            sa.Column("updated_at", sa.DateTime(), nullable=False),
            sa.PrimaryKeyConstraint("question_id"),
        )

    # 4) auditoria de DELEÇÃO em findings — mecanismo definitivo: nada apaga
    # findings sem trilha (anomalia do scan #12: 375 findings sumiram sem
    # evento de aplicação; trigger captura quem/quando/quantos, por qualquer via).
    if "finding_delete_audit" not in existing_tables:
        op.create_table(
            "finding_delete_audit",
            sa.Column("id", sa.BigInteger(), nullable=False),
            sa.Column("deleted_at", sa.DateTime(), server_default=sa.func.now(), nullable=False),
            sa.Column("pg_user", sa.Text(), nullable=False),
            sa.Column("scan_job_ids", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
            sa.Column("affected", sa.Integer(), nullable=False),
            sa.Column("txid", sa.BigInteger(), nullable=False),
            sa.PrimaryKeyConstraint("id"),
        )
        op.execute("""
            CREATE OR REPLACE FUNCTION audit_finding_deletes() RETURNS trigger AS $$
            DECLARE
                ids jsonb;
                n int;
            BEGIN
                SELECT jsonb_agg(DISTINCT scan_job_id), count(*) INTO ids, n FROM old_tbl;
                IF n > 0 THEN
                    INSERT INTO finding_delete_audit (pg_user, scan_job_ids, affected, txid)
                    VALUES (session_user, COALESCE(ids, '[]'::jsonb), n, txid_current());
                END IF;
                RETURN NULL;
            END;
            $$ LANGUAGE plpgsql;
        """)
        op.execute("""
            CREATE OR REPLACE TRIGGER finding_delete_audit_trg
            AFTER DELETE ON findings
            REFERENCING OLD TABLE AS old_tbl
            FOR EACH STATEMENT EXECUTE FUNCTION audit_finding_deletes();
        """)


def downgrade():
    inspector = sa.inspect(op.get_bind())
    tables = set(inspector.get_table_names())
    op.execute("DROP TRIGGER IF EXISTS finding_delete_audit_trg ON findings")
    op.execute("DROP FUNCTION IF EXISTS audit_finding_deletes()")
    for t in ("finding_delete_audit", "jev_question_calibration", "policy_proposals"):
        if t in tables:
            op.drop_table(t)
