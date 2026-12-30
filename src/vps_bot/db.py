import asyncio
import time
from contextlib import asynccontextmanager
from pathlib import Path
from weakref import WeakValueDictionary

from sqlalchemy import event, text
from sqlalchemy.ext.asyncio import create_async_engine

from .config import Settings


def _configure_sqlite(dbapi_connection, _connection_record):
    cursor = dbapi_connection.cursor()
    try:
        cursor.execute("PRAGMA journal_mode=WAL")
        cursor.execute("PRAGMA synchronous=NORMAL")
        cursor.execute("PRAGMA busy_timeout=10000")
        cursor.execute("PRAGMA foreign_keys=ON")
    finally:
        cursor.close()


_UNSET = object()


class Store:
    def __init__(self, path: Path):
        self.path = path.absolute()
        self.engine = create_async_engine(
            "sqlite+aiosqlite:///" + self.path.as_posix(), connect_args={"timeout": 10}
        )
        event.listen(self.engine.sync_engine, "connect", _configure_sqlite)
        self._subscription_locks: WeakValueDictionary[int, asyncio.Lock] = WeakValueDictionary()

    def subscription_lock(self, uid: int) -> asyncio.Lock:
        lock = self._subscription_locks.get(uid)
        if lock is None:
            lock = self._subscription_locks[uid] = asyncio.Lock()
        return lock

    @asynccontextmanager
    async def write(self):
        async with self.engine.connect() as conn:
            await conn.exec_driver_sql("BEGIN IMMEDIATE")
            try:
                yield conn
            except BaseException:
                await conn.rollback()
                raise
            await conn.commit()

    async def rows(self, sql, **params):
        async with self.engine.connect() as c:
            return (await c.execute(text(sql), params)).mappings().all()

    async def chat_ui_get(self, uid: int) -> tuple[int | None, int | None]:
        rows = await self.rows(
            "SELECT screen_mid, anchor_mid FROM chat_ui WHERE uid=:u", u=uid
        )
        if not rows:
            return None, None
        return rows[0]["screen_mid"], rows[0]["anchor_mid"]

    async def chat_ui_set(self, uid: int, *, screen_mid=_UNSET, anchor_mid=_UNSET):
        async with self.write() as c:
            prev = (
                (
                    await c.execute(
                        text("SELECT screen_mid, anchor_mid FROM chat_ui WHERE uid=:u"),
                        {"u": uid},
                    )
                )
                .mappings()
                .first()
            )
            cur_screen = prev["screen_mid"] if prev else None
            cur_anchor = prev["anchor_mid"] if prev else None
            new_screen = cur_screen if screen_mid is _UNSET else screen_mid
            new_anchor = cur_anchor if anchor_mid is _UNSET else anchor_mid
            await c.execute(
                text(
                    "INSERT INTO chat_ui(uid, screen_mid, anchor_mid) VALUES(:u, :s, :a) "
                    "ON CONFLICT(uid) DO UPDATE SET screen_mid=:s, anchor_mid=:a"
                ),
                {"u": uid, "s": new_screen, "a": new_anchor},
            )

    async def diag_count_recent(self, uid: int, since_ts: int) -> int:
        rows = await self.rows(
            "SELECT COUNT(*) AS n FROM diag_requests "
            "WHERE uid=:u AND created_at>=:s AND status!='failed'",
            u=uid,
            s=since_ts,
        )
        return int(rows[0]["n"]) if rows else 0

    async def diag_create(
        self,
        uid: int,
        username: str | None,
        email: str | None,
        scope: str,
        url: str,
        note: str,
    ) -> int:
        now_ts = int(time.time())
        async with self.write() as c:
            res = await c.execute(
                text(
                    "INSERT INTO diag_requests(uid, username, email, scope, url, note, status, created_at) "
                    "VALUES(:u, :un, :em, :sc, :url, :note, 'done', :now)"
                ),
                {
                    "u": uid,
                    "un": username,
                    "em": email,
                    "sc": scope,
                    "url": url,
                    "note": note,
                    "now": now_ts,
                },
            )
            await audit(c, f"diag.check {uid}")
            return int(res.lastrowid)

    async def diag_get(self, req_id: int) -> dict | None:
        rows = await self.rows("SELECT * FROM diag_requests WHERE id=:i", i=req_id)
        return dict(rows[0]) if rows else None

    async def diag_mark_notified(self, req_id: int) -> bool:
        now_ts = int(time.time())
        async with self.write() as c:
            res = await c.execute(
                text(
                    "UPDATE diag_requests SET status='notified', notified_at=:now "
                    "WHERE id=:i AND notified_at IS NULL"
                ),
                {"i": req_id, "now": now_ts},
            )
            if res.rowcount:
                await audit(c, f"diag.notified {req_id}")
            return bool(res.rowcount)

    async def diag_mark_failed(self, req_id: int) -> None:
        async with self.write() as c:
            await c.execute(
                text(
                    "UPDATE diag_requests SET status='failed' "
                    "WHERE id=:i AND status='done' AND notified_at IS NULL"
                ),
                {"i": req_id},
            )

    async def settings(self):
        rows = await self.rows("SELECT value FROM settings WHERE id=1")
        return Settings.model_validate_json(rows[0]["value"]) if rows else Settings()

    async def change(self, key, value):
        if key not in Settings.model_fields:
            raise ValueError()
        async with self.write() as c:
            old = await c.scalar(text("SELECT value FROM settings WHERE id=1"))
            data = (Settings.model_validate_json(old) if old else Settings()).model_dump()
            data[key] = value
            updated = Settings.model_validate(data)
            await c.execute(
                text("INSERT OR REPLACE INTO settings VALUES(1,:v)"),
                {"v": updated.model_dump_json()},
            )
            await audit(c, "settings." + key)
        return updated


async def audit(c, event_name):
    await c.execute(
        text("INSERT INTO audit VALUES(:at,:e)"), {"at": int(time.time()), "e": event_name}
    )
