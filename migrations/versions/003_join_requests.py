"""Persist pending user join requests in SQLite across container restarts."""

import sqlalchemy as sa
from alembic import op

revision = "003"
down_revision = "002"


def upgrade():
    op.create_table(
        "join_requests",
        sa.Column("uid", sa.Integer(), primary_key=True),
        sa.Column("username", sa.Text(), nullable=True),
        sa.Column("full_name", sa.Text(), nullable=False, server_default=""),
        sa.Column("state", sa.Text(), nullable=False, server_default="pending"),
        sa.Column("created_at", sa.Integer(), nullable=False),
        sa.Column("updated_at", sa.Integer(), nullable=False),
        sa.Column("notified_at", sa.Integer(), nullable=False, server_default="0"),
    )


def downgrade():
    op.drop_table("join_requests")
