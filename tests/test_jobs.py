import asyncio
import sqlite3
import tarfile
from contextlib import asynccontextmanager
from datetime import datetime, timedelta
from io import BytesIO
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import httpx
import pyrage
import pytest

from deploy.export import export
from vps_bot.__main__ import health
from vps_bot.backup import Backups, encrypt, expired
from vps_bot.config import Settings
from vps_bot.db import Store
from vps_bot.monitor import Monitor


async def test_ready_and_settings(db):
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=health(db)), base_url="http://test"
    ) as api:
        assert (await api.get("/ready")).status_code == 200
        await db.change("poll_seconds", "75")
        await db.engine.dispose()
        assert (await db.settings()).poll_seconds == 75
        db.path = db.path.with_name("missing")
        assert (await api.get("/ready")).status_code == 503


@pytest.mark.parametrize(
    ("key", "value"),
    [("poll_seconds", 1), ("backup_time", "sun 29:10"), ("timezone", "Bad/Zone"), ("ips", -1)],
)
def test_bad_options(key, value):
    with pytest.raises(ValueError):
        Settings(**{key: value})


async def test_alerts(db):
    notify = AsyncMock()
    api = AsyncMock()
    m = Monitor(db, api, notify)
    api.call.side_effect = OSError()
    for _ in range(5):
        await m.poll()
    assert notify.await_count == 1
    api.call.side_effect = [
        {"master": {"counts": {}}, "nodes": [{"name": "FI", "status": "offline"}]},
        {},
    ]
    await m.poll()
    assert notify.await_count == 2 and "FI" in m.summary
    assert "✅" in notify.await_args.args[0]


async def test_export_and_restore(db, tmp_path):
    await db.change("days", 42)
    manifest = tmp_path / "list"
    manifest.write_text("sqlite " + str(db.path), encoding="utf-8")
    stream = BytesIO()
    export(manifest, stream)
    stream.seek(0)
    key = pyrage.x25519.Identity.generate()
    out = tmp_path / "archive.age"
    await asyncio.to_thread(encrypt, stream, out, str(key.to_public()))
    raw = pyrage.decrypt(out.read_bytes(), [key])
    with tarfile.open(fileobj=BytesIO(raw)) as archive:
        dest = tmp_path / "restored"
        dest.write_bytes(archive.extractfile(archive.getmembers()[0]).read())
    restored = sqlite3.connect(dest)
    try:
        assert (
            Settings.model_validate_json(
                restored.execute("select value from settings").fetchone()[0]
            ).days
            == 42
        )
    finally:
        restored.close()


def test_rotation():
    dates = [datetime(2025, 12, 28) - timedelta(days=i * 7) for i in range(50)]
    runs = [x.strftime("%Y%m%d-%H%M%S") for x in dates]
    keep = set(runs) - expired(runs)
    assert set(runs[:8]) <= keep
    assert all(next(r for r in runs if r.startswith(f"2025{m:02d}")) in keep for m in range(7, 13))
    assert runs[-1] not in keep


async def test_independent_destinations(db, tmp_path):
    job = Backups(db, None, None)
    job.transfer = AsyncMock(side_effect=[OSError(), "file", "123"])
    f = tmp_path / "f"
    f.write_bytes(b"fixture")
    report = await job.deliver("20260101-000000", "test", f, 1)
    assert "⚠️ drive" in report
    records = await db.rows("SELECT target,ref FROM deliveries")
    assert {row["target"]: row["ref"] for row in records} == {
        "drive": None, "debian": "file", "telegram": "123"
    }

    reopened = Store(db.path)
    try:
        retry = Backups(reopened, None, None)
        retry.transfer = AsyncMock()
        report = await retry.deliver("20260101-000000", "test", f, 1)
        assert "⚠️ drive (доставка ещё не подтверждена)" in report
        assert report.count("уже доставлен") == 2
        retry.transfer.assert_not_called()
        f.write_bytes(b"other archive under the same run")
        report = await retry.deliver("20260101-000000", "test", f, 1)
        assert report.count("другой SHA-256") == 3
        retry.transfer.assert_not_called()
    finally:
        await reopened.engine.dispose()


async def test_parallel_backup_deliveries_upload_each_destination_once(db, tmp_path):
    f = tmp_path / "archive.zip"
    f.write_bytes(b"fixture")
    first_upload = asyncio.Event()
    release = asyncio.Event()

    async def transfer(target, path, digest):
        if target == "drive":
            first_upload.set()
            await release.wait()
        return "ref-" + target

    first = Backups(db, None, None)
    reopened = Store(db.path)
    second = Backups(reopened, None, None)
    send = AsyncMock(side_effect=transfer)
    first.transfer = second.transfer = send
    task = asyncio.create_task(first.deliver("20260101-000000", "test", f, 1, allow_rotate=False))
    try:
        await asyncio.wait_for(first_upload.wait(), 3)
        report = await asyncio.wait_for(
            second.deliver("20260101-000000", "test", f, 1, allow_rotate=False), 3
        )
        assert "⚠️ drive (доставка ещё не подтверждена)" in report
    finally:
        release.set()
        await task
        await reopened.engine.dispose()
    assert sorted(call.args[0] for call in send.await_args_list) == ["debian", "drive", "telegram"]
    assert len(await db.rows("SELECT ref FROM deliveries WHERE ref IS NOT NULL")) == 3


async def test_delivery_confirmation_retry_does_not_repeat_upload(db, tmp_path, monkeypatch):
    f = tmp_path / "archive.zip"
    f.write_bytes(b"fixture")
    job = Backups(db, None, None)
    job.transfer = AsyncMock(return_value="remote-ref")
    write = db.write
    retry_needed = True

    @asynccontextmanager
    async def fail_first_confirmation():
        nonlocal retry_needed
        if retry_needed and job.transfer.await_count == 1:
            retry_needed = False
            raise OSError("database temporarily unavailable")
        async with write() as conn:
            yield conn

    monkeypatch.setattr(db, "write", fail_first_confirmation)
    report = await job.deliver("20260101-000000", "test", f, 2, allow_rotate=False)
    assert not retry_needed and report.count("✅") == 3
    assert job.transfer.await_count == 3
    assert len(await db.rows("SELECT ref FROM deliveries WHERE ref IS NOT NULL")) == 3


async def test_delivery_retries_only_idempotent_debian_destination(db, tmp_path, monkeypatch):
    monkeypatch.setattr("vps_bot.backup.asyncio.sleep", AsyncMock())
    f = tmp_path / "archive.zip"
    f.write_bytes(b"fixture")
    job = Backups(db, None, None)
    job.transfer = AsyncMock(
        side_effect=[
            OSError("drive blip"),
            OSError("sftp blip 1"),
            OSError("sftp blip 2"),
            "debian-ref",
            OSError("telegram part 2 blip"),
        ]
    )
    report = await job.deliver("20260101-000000", "test", f, 3, allow_rotate=False)
    assert "⚠️ drive" in report
    assert "✅ debian" in report
    assert "⚠️ telegram" in report
    # 1 drive + 3 debian + 1 telegram = 5 (never replays non-idempotent drive/telegram)
    assert job.transfer.await_count == 5
    records = await db.rows("SELECT target,ref FROM deliveries")
    assert {row["target"]: row["ref"] for row in records} == {
        "drive": None,
        "debian": "debian-ref",
        "telegram": None,
    }


@pytest.mark.parametrize("final_bytes", [b"archive", b"corrupt"])
async def test_sftp_delivery_recovers_lost_rename_response(db, tmp_path, monkeypatch, final_bytes):
    import asyncssh

    from vps_bot import backup

    archive = tmp_path / "archive.zip"
    archive.write_bytes(b"archive")
    dest = "/backups/archive.zip"
    remote = {}

    def put(local, part):
        remote[part] = Path(local).read_bytes()

    @asynccontextmanager
    async def open_file(path, mode):
        if path not in remote:
            raise asyncssh.SFTPNoSuchFile("missing")
        yield SimpleNamespace(read=AsyncMock(side_effect=BytesIO(remote[path]).read))

    def rename(part, dest):
        if dest in remote:
            raise asyncssh.SFTPFileAlreadyExists("destination exists")
        remote[dest] = remote.pop(part)
        remote[dest] = final_bytes
        raise asyncssh.SFTPConnectionLost("rename response lost")

    def remove(path):
        if path not in remote:
            raise asyncssh.SFTPNoSuchFile("missing")
        del remote[path]

    sftp = SimpleNamespace(
        put=AsyncMock(side_effect=put),
        open=open_file,
        rename=AsyncMock(side_effect=rename),
        remove=AsyncMock(side_effect=remove),
    )

    @asynccontextmanager
    async def sftp_session():
        yield sftp

    @asynccontextmanager
    async def connect(_cfg):
        yield SimpleNamespace(start_sftp_client=sftp_session)

    monkeypatch.setattr(backup, "connect", connect)
    monkeypatch.setattr(backup, "drive", lambda *_args: "drive-ref")
    monkeypatch.setattr(backup, "telegram", AsyncMock(return_value="telegram-ref"))
    monkeypatch.setattr(backup.asyncio, "sleep", AsyncMock())
    job = Backups(db, None, SimpleNamespace(owner_id=1))
    job.config = {"drive": {}, "debian": {"folder": "/backups"}}

    report = await job.deliver("20260101-000000", "test", archive, 2, allow_rotate=False)

    if final_bytes == archive.read_bytes():
        assert "✅ debian" in report
        expected_ref = archive.name
    else:
        assert "⚠️ debian" in report
        expected_ref = None
    assert await db.rows("SELECT ref FROM deliveries WHERE target = 'debian'") == [{"ref": expected_ref}]
    assert remote == {dest: final_bytes}
    sftp.put.assert_awaited_once()
    sftp.rename.assert_awaited_once()


@pytest.mark.parametrize(
    ("host", "name", "remote_state"),
    [
        ("fleet", "sally-vpn-20260101-000000.zip", "complete"),
        ("fleet", "sally-vpn-20260101-000000.tar.gz.age", "complete"),
        ("master", "master-20260101-000000.tar.gz.age", "complete"),
        ("fleet", "sally-vpn-20260101-000000.zip", "partial"),
        ("fleet", "sally-vpn-20260101-000000.zip", "wrong_hash"),
    ],
)
async def test_sftp_delivery_recovery_after_restart(db, tmp_path, monkeypatch, host, name, remote_state):
    import asyncssh

    from vps_bot import backup

    run = "20260101-000000"
    archive = tmp_path / name
    archive.write_bytes(b"archive")
    remote = tmp_path / "remote"
    remote.mkdir()
    cfgfile = tmp_path / "backup.toml"
    cfgfile.write_text('[debian]\nfolder = "/backups"\n', encoding="utf-8")
    cfg = SimpleNamespace(backup_config=cfgfile)

    async def transfer(target, path, digest):
        if target == "drive":
            return "drive-ref"
        assert target == "debian"
        part = remote / (name + ".part")
        part.write_bytes(path.read_bytes() if remote_state != "wrong_hash" else b"corrupt")
        if remote_state != "partial":
            part.rename(remote / name)
        raise asyncio.CancelledError

    job = Backups(db, None, cfg)
    job.transfer = transfer
    with pytest.raises(asyncio.CancelledError):
        await job.deliver(run, host, archive, 2, allow_rotate=False)
    assert await db.rows("SELECT ref FROM deliveries WHERE target = 'debian'") == [{"ref": None}]
    archive.unlink()
    await db.engine.dispose()

    @asynccontextmanager
    async def open_file(path, mode):
        assert mode == "rb"
        assert path.startswith("/backups/")
        entry = remote / path.removeprefix("/backups/")
        if not entry.is_file():
            raise asyncssh.SFTPNoSuchFile("missing")
        with entry.open("rb") as stream:
            yield SimpleNamespace(read=AsyncMock(side_effect=stream.read))

    @asynccontextmanager
    async def sftp_session():
        yield SimpleNamespace(open=open_file)

    @asynccontextmanager
    async def connect(_cfg):
        yield SimpleNamespace(start_sftp_client=sftp_session)

    monkeypatch.setattr(backup, "connect", connect)
    reopened = Store(db.path)
    try:
        job = Backups(reopened, None, cfg)
        await job.recover_sftp()
        await job.recover_sftp()
        expected = name if remote_state == "complete" else None
        assert await reopened.rows("SELECT ref FROM deliveries WHERE target = 'debian'") == [
            {"ref": expected}
        ]
    finally:
        await reopened.engine.dispose()


async def test_qr_private(db):
    from aiogram import Bot
    from aiogram.types import Update

    from vps_bot.bot import router

    bot = Bot("123456:example")
    bot.session = AsyncMock()
    dp = router(SimpleNamespace(owner_id=1), db, None, None, None)
    await dp.feed_update(
        bot,
        Update.model_validate(
            {
                "update_id": 1,
                "message": {
                    "message_id": 1,
                    "chat": {"id": 2, "type": "private"},
                    "date": 1000,
                    "text": "/start",
                    "from": {"id": 2, "first_name": "Demo", "is_bot": False},
                },
            }
        ),
    )
    assert "Доступ закрыт" in bot.session.await_args.args[1].text


async def test_backups_view_excludes_unconfirmed_deliveries(db, tmp_path):
    from aiogram import Bot
    from aiogram.types import Update
    from sqlalchemy import text

    from vps_bot.bot import router

    async with db.write() as conn:
        await conn.execute(
            text(
                "INSERT INTO deliveries(run,host,target,ref,digest) VALUES "
                "('20260101-000000','fleet','drive',NULL,'abc'),"
                "('20260101-000000','fleet','debian','ok.zip','abc')"
            )
        )

    bot = Bot("123456:example")
    bot.session = AsyncMock(return_value=SimpleNamespace(message_id=10))
    cfg = SimpleNamespace(owner_id=1, backup_config=tmp_path / "backup.toml")
    dp = router(cfg, db, None, None, AsyncMock(), backups=SimpleNamespace(running=False))
    await dp.feed_update(
        bot,
        Update.model_validate(
            {
                "update_id": 2,
                "message": {
                    "message_id": 2,
                    "chat": {"id": 1, "type": "private"},
                    "date": 1000,
                    "text": "📦 Бэкапы",
                    "from": {"id": 1, "first_name": "Owner", "is_bot": False},
                },
            }
        ),
    )
    rendered = bot.session.await_args.args[1].text
    assert "20260101-000000 · fleet · debian" in rendered
    assert "drive" not in rendered


async def test_drive_uses_bounded_http_timeout_and_resumable_retries(tmp_path, monkeypatch):
    from unittest.mock import MagicMock

    import google_auth_httplib2

    from vps_bot import backup

    captured = {}
    exec_mock = MagicMock()

    class FakeService:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def files(self):
            svc = MagicMock()
            svc.create.return_value.execute = exec_mock
            return svc

    def fake_build(name, version, **kwargs):
        captured.update(kwargs)
        return FakeService()

    f = tmp_path / "archive.zip"
    f.write_bytes(b"fixture")
    digest = backup.checksum(f)
    exec_mock.return_value = {"id": "drv-123", "sha256Checksum": digest}
    monkeypatch.setattr(backup.Credentials, "from_authorized_user_file", lambda _p: object())
    monkeypatch.setattr(backup, "build", fake_build)

    ref = backup.drive({"oauth": "oauth.json", "folder": "fld"}, f, digest)
    assert ref == "drv-123"
    assert "credentials" not in captured
    assert isinstance(captured["http"], google_auth_httplib2.AuthorizedHttp)
    assert captured["http"].http.timeout == backup.DRIVE_HTTP_TIMEOUT
    exec_mock.assert_called_once_with(num_retries=2)


async def test_monitor_poll_skips_overlapping_runs(db):
    started = asyncio.Event()
    release = asyncio.Event()
    calls = 0

    async def slow_call(endpoint):
        nonlocal calls
        calls += 1
        started.set()
        await release.wait()
        if endpoint == "nodes/overview":
            return {"master": {"counts": {}}, "nodes": []}
        return {"cpu": 1.0, "mem": {"current": 1, "total": 10}, "xray": {"state": "running"}}

    m = Monitor(db, SimpleNamespace(call=slow_call), AsyncMock(), probe_tls=False)
    first = asyncio.create_task(m.poll())
    try:
        await asyncio.wait_for(started.wait(), 3)
        await m.poll()  # overlapping call must be skipped immediately
        assert calls == 1
    finally:
        release.set()
        await first
    assert calls == 2


async def test_backup_remove_ignores_missing_remote_files(monkeypatch):
    from unittest.mock import MagicMock

    import asyncssh
    from googleapiclient.errors import HttpError

    from vps_bot import backup

    # 1. Google Drive 404 is treated as already removed; 500 still raises
    status_holder = {"status": 404}

    class FakeService:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def files(self):
            svc = MagicMock()
            svc.update.return_value.execute.side_effect = HttpError(
                SimpleNamespace(status=status_holder["status"], reason="err"), b"{}"
            )
            return svc

    monkeypatch.setattr(backup.Credentials, "from_authorized_user_file", lambda _p: object())
    monkeypatch.setattr(backup, "build", lambda *_a, **_kw: FakeService())
    assert backup.drive({"oauth": "o.json", "folder": "f"}, None, None, remove="missing-id") is None

    status_holder["status"] = 500
    with pytest.raises(HttpError):
        backup.drive({"oauth": "o.json", "folder": "f"}, None, None, remove="err-id")

    # 2. Debian SFTP SFTPNoSuchFile is treated as already removed
    class FakeSFTP:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def remove(self, _path):
            raise asyncssh.SFTPNoSuchFile("missing")

    @asynccontextmanager
    async def fake_connect(_cfg):
        yield SimpleNamespace(start_sftp_client=FakeSFTP)

    monkeypatch.setattr(backup, "connect", fake_connect)
    assert await backup.debian({"folder": "/backups"}, None, None, remove="old.zip") is None


def test_export_dir_skips_broken_entries(tmp_path, monkeypatch):
    from pathlib import Path as RealPath

    root = tmp_path / "etc"
    root.mkdir()
    good = root / "ok.conf"
    good.write_text("ok", encoding="utf-8")
    broken = root / "dangling.pem"
    broken.write_text("placeholder", encoding="utf-8")

    orig_resolve = RealPath.resolve

    def flaky_resolve(self, strict=False):
        if self == broken and strict:
            raise FileNotFoundError(str(self))
        return orig_resolve(self, strict=strict)

    monkeypatch.setattr(RealPath, "resolve", flaky_resolve)
    manifest = tmp_path / "m.list"
    manifest.write_text(f"dir {root}\n", encoding="utf-8")
    stream = BytesIO()
    export(manifest, stream)
    stream.seek(0)
    with tarfile.open(fileobj=stream, mode="r:gz") as tar:
        names = tar.getnames()
    assert any(n.endswith("ok.conf") for n in names)
    assert not any(n.endswith("dangling.pem") for n in names)


def test_export_sqlite_backup_enforces_deadline_under_exclusive_lock(tmp_path):
    import time

    db_path = tmp_path / "locked.db"
    locker = sqlite3.connect(db_path, isolation_level=None)
    try:
        locker.execute("CREATE TABLE t(x INTEGER)")
        locker.execute("INSERT INTO t VALUES (1)")
        locker.execute("BEGIN EXCLUSIVE")
        manifest = tmp_path / "m.list"
        manifest.write_text(f"sqlite {db_path}\n", encoding="utf-8")
        started = time.monotonic()
        with pytest.raises(TimeoutError):
            export(manifest, BytesIO(), sqlite_timeout=0.25)
        assert time.monotonic() - started < 2.0
    finally:
        locker.execute("ROLLBACK")
        locker.close()
