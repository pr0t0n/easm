from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql


revision = "0045_family_skill_packs"
down_revision = "0044_scan_validation_metrics"
branch_labels = None
depends_on = None


def upgrade():
    inspector = sa.inspect(op.get_bind())
    existing_tables = set(inspector.get_table_names())

    if "family_skill_packs" not in existing_tables:
        op.create_table(
            "family_skill_packs",
            sa.Column("family", sa.String(length=60), nullable=False),
            sa.Column("payloads", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
            sa.Column("manual_techniques", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
            sa.Column("validators", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
            sa.Column("evidence_bar", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
            sa.Column("sources", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
            sa.Column("quality_score", sa.Float(), nullable=False),
            sa.Column("h1_depth", sa.Integer(), nullable=False),
            sa.Column("platform_complete", sa.Boolean(), nullable=False),
            sa.Column("updated_at", sa.DateTime(), nullable=False),
            sa.PrimaryKeyConstraint("family"),
        )


def downgrade():
    inspector = sa.inspect(op.get_bind())
    if "family_skill_packs" in set(inspector.get_table_names()):
        op.drop_table("family_skill_packs")
