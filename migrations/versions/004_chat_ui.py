"""Persist last bot screen and reply-keyboard anchor message IDs across restarts."""

import sqlalchemy as sa
from alembic import op

revision = "004"
down_revision = "003"


def upgrade():
    op.create_table(
        "chat_ui",
        sa.Column("uid", sa.Integer(), primary_key=True),
        sa.Column("screen_mid", sa.Integer(), nullable=True),
        sa.Column("anchor_mid", sa.Integer(), nullable=True),
    )


def downgrade():
    op.drop_table("chat_ui")
