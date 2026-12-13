"""Preserve unknown provenance for existing evidence."""
from alembic import op
import sqlalchemy as sa

revision = "af211903de51"
down_revision = "b84031ce4201"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("evidence", sa.Column("source", sa.String(32), nullable=True))


def downgrade():
    with op.batch_alter_table("evidence") as batch:
        batch.drop_column("source")
