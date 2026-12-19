"""Keep structured details alongside existing activity records."""
import sqlalchemy as sa
from alembic import op

revision = "b84031ce4201"
down_revision = "93e489a89520"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("activity_logs", sa.Column("details", sa.JSON(), nullable=True))
    op.create_index("ix_activity_history", "activity_logs", ["assessment_id", "timestamp", "id"])


def downgrade():
    op.drop_index("ix_activity_history", table_name="activity_logs")
    with op.batch_alter_table("activity_logs") as batch:
        batch.drop_column("details")
