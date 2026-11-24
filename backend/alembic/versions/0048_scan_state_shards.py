from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql


revision = "0048_scan_state_shards"
down_revision = "0047_family_pack_smell_rules"
branch_labels = None
depends_on = None


def upgrade():
    inspector = sa.inspect(op.get_bind())
    if "scan_state_shards" in set(inspector.get_table_names()):
        return
    op.create_table(
        "scan_state_shards",
        sa.Column("scan_job_id", sa.Integer(), sa.ForeignKey("scan_jobs.id"), nullable=False),
        sa.Column("shard_key", sa.String(length=240), nullable=False),
        sa.Column("value", postgresql.JSONB(astext_type=sa.Text()), nullable=False, server_default="{}"),
        sa.Column("updated_at", sa.DateTime(), nullable=False, server_default=sa.func.now()),
        sa.PrimaryKeyConstraint("scan_job_id", "shard_key", name="pk_scan_state_shards"),
    )
    op.create_index("ix_scan_state_shards_scan_job_id", "scan_state_shards", ["scan_job_id"])


def downgrade():
    inspector = sa.inspect(op.get_bind())
    if "scan_state_shards" in set(inspector.get_table_names()):
        op.drop_index("ix_scan_state_shards_scan_job_id", table_name="scan_state_shards")
        op.drop_table("scan_state_shards")
