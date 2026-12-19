"""Allow reviewers to explain severity without changing historical records."""
import sqlalchemy as sa
from alembic import op

revision = "c3e402ab172d"
down_revision = "af211903de51"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("findings", sa.Column("severity_rationale", sa.Text(), nullable=True))


def downgrade():
    with op.batch_alter_table("findings") as batch:
        batch.drop_column("severity_rationale")
