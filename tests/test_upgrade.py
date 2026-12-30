import sqlite3

from alembic import command
from alembic.config import Config


def test_upgrade_preserves_existing_users_without_cleanup(tmp_path, monkeypatch):
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    config = Config("alembic.ini")
    command.upgrade(config, "001")
    path = tmp_path / "bot.db"
    db = sqlite3.connect(path)
    try:
        db.executemany(
            "INSERT INTO users VALUES(?,?,?,?)",
            [(n, f"user{n}", f"tg-{n}", f"identity{n}") for n in range(1, 13)],
        )
        db.commit()
        command.upgrade(config, "head")
        assert db.execute("SELECT COUNT(*),COUNT(bot_origin) FROM users").fetchone() == (12, 0)
        cols = [r[1] for r in db.execute("PRAGMA table_info(join_requests)").fetchall()]
        assert {"uid", "username", "full_name", "state", "created_at", "updated_at", "notified_at"} <= set(cols)
        ui_cols = [r[1] for r in db.execute("PRAGMA table_info(chat_ui)").fetchall()]
        assert {"uid", "screen_mid", "anchor_mid"} <= set(ui_cols)
    finally:
        db.close()
