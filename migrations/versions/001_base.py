"""Activation journal, subscriptions and scheduled jobs."""

from alembic import op

revision = "001"
down_revision = None


def upgrade():
    for table in (
        "settings(id INTEGER PRIMARY KEY CHECK(id=1), value TEXT NOT NULL)",
        "invites(hash TEXT PRIMARY KEY, username TEXT, email TEXT, identity TEXT, expires INTEGER, uid INTEGER UNIQUE, state TEXT DEFAULT 'open', payload TEXT)",
        "users(uid INTEGER PRIMARY KEY, username TEXT, email TEXT UNIQUE COLLATE NOCASE, identity TEXT NOT NULL)",
        "alerts(name TEXT PRIMARY KEY, failures INTEGER NOT NULL, active INTEGER NOT NULL)",
        "audit(at INTEGER, event TEXT)",
        "deliveries(run TEXT, host TEXT, target TEXT, ref TEXT, digest TEXT, PRIMARY KEY(run,host,target))",
    ):
        op.execute("CREATE TABLE " + table)


def downgrade():
    for table in ("deliveries", "audit", "alerts", "users", "invites", "settings"):
        op.drop_table(table)
