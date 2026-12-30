"""Track the original panel record only for new bot-created clients."""

import sqlalchemy as sa
from alembic import op

revision = "002"
down_revision = "001"


def upgrade():
    # Earlier bindings lack a verified panel record ID. Never infer ownership by name.
    op.add_column("users", sa.Column("bot_origin", sa.Text(), nullable=True))


def downgrade():
    op.drop_column("users", "bot_origin")
