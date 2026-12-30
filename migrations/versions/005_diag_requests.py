"""Store user site-diagnostic requests and quota tracking."""

import sqlalchemy as sa
from alembic import op

revision = "005"
down_revision = "004"


def upgrade():
    op.create_table(
        "diag_requests",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("uid", sa.Integer(), nullable=False),
        sa.Column("username", sa.Text(), nullable=True),
        sa.Column("email", sa.Text(), nullable=True),
        sa.Column("scope", sa.Text(), nullable=False),
        sa.Column("url", sa.Text(), nullable=False),
        sa.Column("note", sa.Text(), nullable=True),
        sa.Column("status", sa.Text(), nullable=False),
        sa.Column("created_at", sa.Integer(), nullable=False),
        sa.Column("notified_at", sa.Integer(), nullable=True),
    )
    op.create_index("ix_diag_requests_uid_created", "diag_requests", ["uid", "created_at"])


def downgrade():
    op.drop_index("ix_diag_requests_uid_created", table_name="diag_requests")
    op.drop_table("diag_requests")
