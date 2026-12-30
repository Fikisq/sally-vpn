"""Persist a subscription rotation until the panel confirms it."""

import sqlalchemy as sa
from alembic import op

revision = "006"
down_revision = "005"


def upgrade():
    op.create_table(
        "subscription_rotations",
        sa.Column(
            "uid", sa.Integer(), sa.ForeignKey("users.uid", ondelete="CASCADE"), primary_key=True
        ),
        sa.Column("email", sa.Text(), nullable=False),
        sa.Column("old_identity", sa.Text(), nullable=False),
        sa.Column("new_sub_id", sa.Text(), nullable=False),
        sa.Column("panel_origin", sa.Text(), nullable=True),
    )


def downgrade():
    op.drop_table("subscription_rotations")
