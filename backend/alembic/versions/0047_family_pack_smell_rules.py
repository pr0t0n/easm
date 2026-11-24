from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql


revision = "0047_family_pack_smell_rules"
down_revision = "0046_quality_orchestrator"
branch_labels = None
depends_on = None


def upgrade():
    inspector = sa.inspect(op.get_bind())
    if "family_skill_packs" not in set(inspector.get_table_names()):
        return
    existing_cols = {c["name"] for c in inspector.get_columns("family_skill_packs")}
    if "smell_rules" not in existing_cols:
        op.add_column(
            "family_skill_packs",
            sa.Column(
                "smell_rules",
                postgresql.JSONB(astext_type=sa.Text()),
                nullable=False,
                server_default="[]",
            ),
        )


def downgrade():
    inspector = sa.inspect(op.get_bind())
    if "family_skill_packs" not in set(inspector.get_table_names()):
        return
    existing_cols = {c["name"] for c in inspector.get_columns("family_skill_packs")}
    if "smell_rules" in existing_cols:
        op.drop_column("family_skill_packs", "smell_rules")
