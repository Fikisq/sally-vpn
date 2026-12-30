import asyncio
import tarfile
import tomllib
import tracemalloc
from io import BytesIO
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import httpx
import pyrage
import pytest
from aiogram import Bot
from aiogram.exceptions import TelegramBadRequest
from aiogram.types import Update

from deploy.export import export
from vps_bot import backup, cli, monitor
from vps_bot.access import Denied, approve_invite, safe_tg_id
from vps_bot.bot import router
from vps_bot.management import sum_traffic


async def test_sqlite_wal_and_rollback(db):
    rows = await db.rows("PRAGMA journal_mode")
    assert str(next(iter(rows[0].values()))).lower() == "wal"

    with pytest.raises(RuntimeError):
        async with db.write() as c:
            await c.exec_driver_sql("INSERT INTO audit VALUES(1, 'should_rollback')")
            raise RuntimeError("boom")

    assert not await db.rows("SELECT * FROM audit WHERE event='should_rollback'")


async def test_existing_user_cannot_trigger_orphan_client_add(db):
    api = AsyncMock()
    api.client.return_value = {
        "client": {"email": "old", "subId": "s1", "id": 10, "tgId": 0},
        "inboundIds": [1],
    }
    await approve_invite(db, api, 77, "alice", "old")

    await db.change("inbounds", [1])
    with pytest.raises(Denied):
        await approve_invite(db, api, 77, "alice")
    api.call.assert_not_called()


def test_safe_tg_id_and_empty_traffic():
    assert safe_tg_id(0) == 0
    assert safe_tg_id("") == 0
    assert safe_tg_id("12345") == 12345
    assert safe_tg_id("@notanumber") is None
    assert safe_tg_id(True) is None
    assert safe_tg_id(-5) is None
    assert sum_traffic(None) == (0.0, 0.0)
    assert sum_traffic({}) == (0.0, 0.0)
    assert sum_traffic([{"up": 2**30, "down": None}]) == (1.0, 0.0)


async def test_update_deduplication(db):
    bot = Bot("123456:example")
    bot.session = AsyncMock()
    dp = router(SimpleNamespace(owner_id=1), db, AsyncMock(), None, AsyncMock(), dedup=True)
    upd = Update.model_validate(
        {
            "update_id": 500,
            "message": {
                "message_id": 1,
                "chat": {"id": 1, "type": "private"},
                "date": 1000,
                "text": "/start",
                "from": {"id": 1, "first_name": "Owner", "is_bot": False},
            },
        }
    )
    await dp.feed_update(bot, upd)
    first_count = bot.session.await_count
    await dp.feed_update(bot, upd)
    assert first_count > 0 and bot.session.await_count == first_count
    assert "Sally VPN" in bot.session.await_args.args[1].text


async def test_edit_in_place_and_qr_fallback(db):
    bot = Bot("123456:example")
    bot.session = AsyncMock()
    api = AsyncMock()
    api.inbounds_info.return_value = [
        {"id": 1, "remark": "DE", "enable": True},
        {"id": 4, "remark": "FI-off", "enable": False},
    ]
    dp = router(SimpleNamespace(owner_id=1), db, api, None, AsyncMock())

    cb = Update.model_validate(
        {
            "update_id": 1,
            "callback_query": {
                "id": "cb1",
                "from": {"id": 1, "first_name": "Owner", "is_bot": False},
                "chat_instance": "x",
                "message": {
                    "message_id": 10,
                    "date": 1000,
                    "chat": {"id": 1, "type": "private"},
                    "text": "old",
                },
                "data": "inbounds",
            },
        }
    )
    await dp.feed_update(bot, cb)
    method = bot.session.await_args.args[1]
    assert type(method).__name__ == "EditMessageText"
    assert any("(выкл)" in btn.text for row in method.reply_markup.inline_keyboard for btn in row)

    # Simulate "message is not modified" -> silently ignored without sending a duplicate
    async def raise_not_modified(_bot, req, **_kwargs):
        if type(req).__name__ == "EditMessageText":
            raise TelegramBadRequest(method=req, message="Bad Request: message is not modified")
        return True

    bot.session.side_effect = raise_not_modified
    before = bot.session.await_count
    await dp.feed_update(bot, cb)
    # AnswerCallbackQuery + EditMessageText (no extra SendMessage!)
    assert bot.session.await_count == before + 2


async def test_manual_backup_trigger_nonblocking_and_responsive(db, tmp_path):
    cfgfile = tmp_path / "backup.toml"
    cfgfile.write_text('recipient="age1test"\n', encoding="utf-8")
    cfg = SimpleNamespace(owner_id=1, backup_config=cfgfile, data_dir=tmp_path)
    bot = Bot("123456:example")
    bot.session = AsyncMock()

    started = asyncio.Event()
    release = asyncio.Event()
    backups = backup.Backups(db, bot, cfg)

    async def slow_run(manual=False):
        async with backups.lock:
            started.set()
            await release.wait()
        return True

    backups.run = slow_run
    dp = router(cfg, db, AsyncMock(), SimpleNamespace(summary="ok"), AsyncMock(), backups=backups)

    async def click(data):
        await dp.feed_update(
            bot,
            Update.model_validate(
                {
                    "update_id": 1,
                    "callback_query": {
                        "id": "c",
                        "from": {"id": 1, "first_name": "Owner", "is_bot": False},
                        "chat_instance": "z",
                        "message": {
                            "message_id": 5,
                            "date": 1000,
                            "chat": {"id": 1, "type": "private"},
                            "text": "m",
                        },
                        "data": data,
                    },
                }
            ),
        )
        return bot.session.await_args.args[1]

    ask = await click("backup_ask")
    confirm_cb = next(
        btn.callback_data
        for row in ask.reply_markup.inline_keyboard
        for btn in row
        if (btn.callback_data or "").startswith("backup_go:")
    )
    launched = await click(confirm_cb)
    assert "в фоне" in launched.text
    await asyncio.wait_for(started.wait(), timeout=2)

    # While backup is actively running, bot MUST respond immediately to other commands!
    resp = await asyncio.wait_for(click("monitor"), timeout=1)
    assert resp.text == "ok"

    release.set()
    await asyncio.wait_for(backups.task, timeout=2)


async def test_rotation_failure_preserves_fresh_delivery(db, tmp_path):
    job = backup.Backups(db, AsyncMock(), SimpleNamespace(owner_id=1))
    # Pre-seed 20 old runs so rotation will attempt to remove old files
    async with db.write() as c:
        for i in range(1, 20):
            run = f"202401{i:02d}-040000"
            await c.execute(
                backup.deliveries.insert().values(
                    run=run, host="master", target="drive", ref=f"old-{i}", digest="d"
                )
            )

    async def fake_transfer(target, path, digest, remove=None):
        if remove is not None:
            raise OSError("transient delete error")
        return "new-ref"

    job.transfer = fake_transfer
    f = tmp_path / "sample.age"
    f.write_bytes(b"encrypted-data")
    report = await job.deliver("20261227-040000", "master", f, 1)
    assert "✅ drive (⚠️ ротация)" in report
    assert await db.rows(
        "SELECT 1 FROM deliveries WHERE run='20261227-040000' AND target='drive'"
    )


async def test_telegram_multipart_and_cli_restore_roundtrip(db, tmp_path):
    await db.change("days", 77)
    cfg_file = tmp_path / "sample.conf"
    cfg_file.write_text("key=value\n", encoding="utf-8")
    media_dir = tmp_path / "site"
    media_dir.mkdir()
    (media_dir / "index.html").write_text("<h1>ok</h1>", encoding="utf-8")
    (media_dir / "big.mp4").write_bytes(b"0" * 1024)
    (media_dir / "debug.log").write_text("ignore", encoding="utf-8")

    manifest = tmp_path / "manifest.list"
    manifest.write_text(
        "\n".join(
            [
                f"sqlite {db.path}",
                f"file {cfg_file}",
                f"optional_file {tmp_path / 'does-not-exist.conf'}",
                f"dir {media_dir}",
            ]
        ),
        encoding="utf-8",
    )

    key_file = tmp_path / "owner.agekey"
    recipient = cli.age_keygen(key_file)
    assert cli.age_verify(recipient) == recipient

    raw_tar = BytesIO()
    export(manifest, raw_tar)
    raw_tar.seek(0)
    archive = tmp_path / "master-20261227-040000.tar.gz.age"
    backup.encrypt(raw_tar, archive, recipient)

    # Simulate Telegram splitting into small parts
    sent_files: list[tuple[str, bytes]] = []
    fake_bot = SimpleNamespace()

    async def send_doc(uid, doc, caption, request_timeout):
        sent_files.append((doc.filename, doc.data))
        return SimpleNamespace(message_id=len(sent_files))

    fake_bot.send_document = send_doc
    digest = backup.checksum(archive)
    ids = await backup.telegram(fake_bot, 1, archive, digest, part_size=500)
    assert len(sent_files) > 1 and len(ids.split(",")) == len(sent_files)

    # Save parts and restore via CLI
    parts_dir = tmp_path / "parts"
    parts_dir.mkdir()
    for name, payload in sent_files:
        (parts_dir / name).write_bytes(payload)

    dest = tmp_path / "restored"
    result = cli.restore_archive(
        parts_dir / archive.name, key_file, dest, expected_sha256=digest
    )
    assert result["parts"] == len(sent_files)
    assert result["sha256"] == digest
    assert any(v == "ok" for v in result["databases"].values())

    # Verify excluded files were NOT archived and included files WERE restored
    all_names = [p.name for p in dest.rglob("*") if p.is_file()]
    assert "bot.db" in all_names
    assert "sample.conf" in all_names
    assert "index.html" in all_names
    assert "big.mp4" not in all_names
    assert "debug.log" not in all_names


def test_complete_site_tree_in_age_and_zip(tmp_path):
    import pyzipper

    web = tmp_path / "www"
    site = web / "sally-site"
    (site / "files-private").mkdir(parents=True)
    (site / "files" / "cache").mkdir(parents=True)
    (site / "manifest-public.json").write_bytes(b"{}")
    (site / "files" / "cache" / "data.mp4").write_bytes(b"example")
    (web / "other.mp4").write_bytes(b"skip")
    manifest = tmp_path / "manifest.list"
    manifest.write_text(f"tree {site}\ndir {web}\n", encoding="utf-8")
    raw = tmp_path / "site.tar.gz"
    with raw.open("wb") as stream:
        export(manifest, stream)
    with tarfile.open(raw) as tar:
        assert len(tar.getnames()) == len(set(tar.getnames()))
        assert not any(n.endswith("other.mp4") for n in tar.getnames())
    prefix = "master/" + site.relative_to(site.anchor).as_posix()
    archives = [("master", raw)]
    key = tmp_path / "sample.agekey"
    age = tmp_path / "site.tar.gz.age"
    backup.bundle_hosts(archives, age, cli.age_keygen(key))
    dest = tmp_path / "restored"
    cli.restore_archive(age, key, dest)
    assert (dest / prefix / "files-private").is_dir()
    assert (dest / prefix / "files/cache/data.mp4").read_bytes() == b"example"
    zipped = tmp_path / "site.zip"
    backup.bundle_hosts_zip(archives, zipped, "test-only")
    with pyzipper.AESZipFile(zipped) as zf:
        zf.setpassword(b"test-only")
        assert zf.getinfo(prefix + "/files-private/").is_dir()
        assert zf.read(prefix + "/files/cache/data.mp4") == b"example"


def test_restore_rejects_bad_checksum_and_path_traversal(tmp_path):
    key_file = tmp_path / "k.agekey"
    recipient = cli.age_keygen(key_file)

    buf = BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        info = tarfile.TarInfo(name="../escape.txt")
        data = b"pwned"
        info.size = len(data)
        tar.addfile(info, BytesIO(data))
    buf.seek(0)
    arch = tmp_path / "bad.tar.gz.age"
    backup.encrypt(buf, arch, recipient)

    with pytest.raises(ValueError, match="SHA-256 mismatch"):
        cli.restore_archive(arch, key_file, tmp_path / "out1", expected_sha256="0" * 64)

    with pytest.raises(ValueError, match="Unsafe archive member"):
        cli.restore_archive(arch, key_file, tmp_path / "out2")


def test_restore_zip_uses_hidden_prompt_and_reassembles_parts(tmp_path, monkeypatch):
    import sqlite3
    from contextlib import closing

    import pyzipper

    source = tmp_path / "source.db"
    with closing(sqlite3.connect(source)) as conn:
        conn.execute("CREATE TABLE sample(id INTEGER PRIMARY KEY)")

    archive = tmp_path / "backup.zip"
    with pyzipper.AESZipFile(archive, "w", encryption=pyzipper.WZ_AES) as zf:
        zf.setpassword(b"test-only")
        zf.write(source, "host/sample.db")
    data = archive.read_bytes()
    mid = len(data) // 2
    (tmp_path / "backup.zip.0001").write_bytes(data[:mid])
    (tmp_path / "backup.zip.0002").write_bytes(data[mid:])
    archive.unlink()
    prompt = Mock(return_value="test-only")
    monkeypatch.setattr(cli.getpass, "getpass", prompt)
    dest = tmp_path / "restored"
    dest.mkdir()
    assert cli.main([
        "restore", "--input", str(archive), "--dest", str(dest),
    ]) == 0
    assert (dest / "host/sample.db").read_bytes() == source.read_bytes()
    prompt.assert_called_once()

    dest_part = tmp_path / "restored-from-part"
    prompt.reset_mock()
    assert cli.main([
        "restore", "--input", str(tmp_path / "backup.zip.0001"), "--dest", str(dest_part),
    ]) == 0
    assert (dest_part / "host/sample.db").read_bytes() == source.read_bytes()
    prompt.assert_called_once()


def test_restore_zip_does_not_publish_failed_or_overlapping_restore(tmp_path):
    import pyzipper

    archive = tmp_path / "backup.zip"
    with pyzipper.AESZipFile(archive, "w", encryption=pyzipper.WZ_AES) as zf:
        zf.setpassword(b"test-only")
        zf.writestr("host/conf.txt", "configuration")
        zf.writestr("host/sample.db", "not a SQLite database")
    dest = tmp_path / "existing"
    (dest / "host").mkdir(parents=True)
    sentinel = dest / "host/conf.txt"
    sentinel.write_text("existing")

    with pytest.raises(ValueError, match="empty directory"):
        cli.restore_archive(archive, None, dest, password="test-only")
    assert sentinel.read_text() == "existing"
    fresh = tmp_path / "fresh"
    with pytest.raises(ValueError, match="SQLite integrity check failed"):
        cli.restore_archive(archive, None, fresh, password="test-only")
    assert not fresh.exists()
    with pytest.raises(RuntimeError, match="Bad password"):
        cli.restore_archive(archive, None, fresh, password="incorrect")
    assert not fresh.exists()
    assert not list(tmp_path.glob(".sally-restore-*"))


def test_oauth_url_and_code_exchange():
    url = cli.build_oauth_url("cid", "http://127.0.0.1:1234/callback", "st", "ch")
    assert "access_type=offline" in url and "prompt=consent" in url and "code_challenge=ch" in url

    def handler(req: httpx.Request) -> httpx.Response:
        assert req.method == "POST"
        return httpx.Response(200, json={"access_token": "a", "refresh_token": "ref-xyz"})

    creds = cli.exchange_oauth_code(
        "cid",
        "csec",
        "code1",
        "http://127.0.0.1:1234/callback",
        "ver1",
        transport=httpx.MockTransport(handler),
    )
    assert creds["type"] == "authorized_user"
    assert creds["refresh_token"] == "ref-xyz"


async def test_monitor_passive_tls_and_alert_retry(db, monkeypatch):
    notify_calls = 0

    async def flaky_notify(msg):
        nonlocal notify_calls
        notify_calls += 1
        if notify_calls == 1:
            raise OSError("telegram down")

    api = AsyncMock()
    api.call.side_effect = [
        {
            "master": {"counts": {"onlineCount": 3}},
            "nodes": [
                {
                    "id": 2,
                    "name": "node-fi",
                    "status": "online",
                    "address": "node-fi.example.org",
                    "cpuPct": 10.0,
                    "memPct": 25.0,
                    "uptimeSecs": 90000,
                    "xrayState": "running",
                    "latencyMs": 22,
                    "netUp": 2048,
                    "netDown": 4096,
                    "telemetry": {},
                }
            ],
        },
        {
            "cpu": 5.0,
            "mem": {"current": 500, "total": 1000},
            "disk": {"current": 400, "total": 1000},
            "xray": {"state": "running"},
            "uptime": 7200,
            "netIO": {"up": 1024, "down": 2048},
        },
    ]

    async def fake_probe(host, port=443, timeout=4.0):
        return 10 if host == "node-fi.example.org" else 60

    monkeypatch.setattr(monitor, "probe_cert_days", fake_probe)
    m = monitor.Monitor(db, api, flaky_notify, master_url="https://master.example.org/main")
    await m.poll()
    assert "DISK 40.0%" in m.summary
    assert "DISK —" in m.summary  # remote node disk must NOT be fabricated as 0%
    assert "TLS 10 д" in m.summary
    assert "TLS 60 д" in m.summary

    # Alert retry: first notification fails -> must retry on next poll until delivered
    await m.alerts({"Test • TLS": True})
    await m.alerts({"Test • TLS": True})
    await m.alerts({"Test • TLS": True})  # 3rd failure triggers notify -> raises OSError
    assert notify_calls == 1
    row = (await db.rows("SELECT * FROM alerts WHERE name='Test • TLS'"))[0]
    assert row["active"] == 0  # NOT marked active because notify failed!
    await m.alerts({"Test • TLS": True})  # retries and succeeds
    assert notify_calls == 2
    row = (await db.rows("SELECT * FROM alerts WHERE name='Test • TLS'"))[0]
    assert row["active"] == 1


def test_backup_inventory_uses_declared_order_and_rejects_bad_names():
    from vps_bot.backup import backup_hosts

    config = {"master": {}, "additional-node": {}, "drive": {}, "debian": {}}
    assert backup_hosts(config) == ("master", "additional-node")
    assert backup_hosts({**config, "hosts": ["additional-node", "master"]}) == (
        "additional-node",
        "master",
    )
    for hosts in ([], ["missing"], ["drive"], ["master", "master"], ["../master"], "master"):
        with pytest.raises(ValueError):
            backup_hosts({**config, "hosts": hosts})


def test_backup_manifests_well_formed():
    manifests_dir = Path("deploy/manifests")
    config = tomllib.loads(Path("deploy/backup.example.toml").read_text(encoding="utf-8"))
    for host in backup.backup_hosts(config):
        path = manifests_dir / f"{host}.list"
        assert path.is_file(), f"Missing manifest for {host}"
        entries = [
            line.strip()
            for line in path.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.strip().startswith("#")
        ]
        assert entries, f"Empty manifest for {host}"
        assert any(e.startswith("sqlite ") for e in entries)
        for entry in entries:
            kind, raw = entry.split(maxsplit=1)
            assert kind in {"sqlite", "file", "optional_file", "dir", "tree"}
            assert raw.startswith("/")
            assert not raw.endswith(".log") and not raw.endswith(".mp4")
            assert "agekey" not in raw.lower()


def test_memory_footprint_during_export_and_encrypt(db, tmp_path):
    payload = tmp_path / "blob.bin"
    payload.write_bytes(b"A" * (2 * 1024 * 1024))
    manifest = tmp_path / "m.list"
    manifest.write_text(f"file {payload}\n", encoding="utf-8")
    recipient = str(pyrage.x25519.Identity.generate().to_public())

    tracemalloc.start()
    try:
        buf = BytesIO()
        export(manifest, buf)
        buf.seek(0)
        backup.encrypt(buf, tmp_path / "out.age", recipient)
        _current, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    # Peak Python heap during 2 MiB backup+encrypt should remain compact (< 25 MiB)
    assert peak < 25 * 1024 * 1024


def test_requirements_txt_contains_core_deps():
    text = Path("requirements.txt").read_text(encoding="utf-8").lower()
    for pkg in ("aiogram==", "fastapi==", "sqlalchemy==", "aiosqlite==", "alembic==", "pyrage==", "asyncssh=="):
        assert pkg in text, f"{pkg} missing from requirements.txt"


async def test_owner_unbound_sub_and_panel_clients_ux(db):
    from aiogram import Bot
    from aiogram.types import Update

    from vps_bot.bot import router
    from vps_bot.panel import Panel

    raw_inbounds = [
        {
            "id": 1,
            "remark": "DE",
            "enable": True,
            "settings": '{"clients":[{"email":"denis","enable":true},{"email":"max","enable":false}]}',
        },
        {
            "id": 2,
            "remark": "FI",
            "enable": True,
            "settings": '{"clients":[{"email":"denis","enable":true}]}',
        },
    ]

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path.endswith("/inbounds/list"):
            return httpx.Response(200, json={"success": True, "obj": raw_inbounds})
        if req.url.path.endswith("/clients/get") and req.url.params.get("email") == "denis":
            return httpx.Response(
                200,
                json={
                    "success": True,
                    "obj": {
                        "client": {"id": "u1", "email": "denis", "subId": "sub1", "enable": True},
                        "inboundIds": [1, 2],
                    },
                },
            )
        return httpx.Response(404, json={"success": False})

    panel = Panel("https://panel.example.org", "tok", transport=httpx.MockTransport(handler))
    summary = await panel.clients_summary()
    assert summary == [
        {"email": "denis", "enable": True, "inbounds": 2, "tgId": ""},
        {"email": "max", "enable": False, "inbounds": 1, "tgId": ""},
    ]

    bot = Bot("123456:example")
    bot.session = AsyncMock(return_value=SimpleNamespace(username="sally_test_bot"))
    cfg = SimpleNamespace(
        owner_id=1, subscription_base="https://sub.example.org/s/", backup_config=None
    )
    dp = router(cfg, db, panel, SimpleNamespace(summary="ok"), AsyncMock())

    # 1. Admin /start renders persistent 2-column ReplyKeyboard without removed tabs
    await dp.feed_update(
        bot,
        Update.model_validate(
            {
                "update_id": 100,
                "message": {
                    "message_id": 1,
                    "chat": {"id": 1, "type": "private"},
                    "date": 1000,
                    "text": "/start",
                    "from": {"id": 1, "first_name": "Owner", "is_bot": False},
                },
            }
        ),
    )
    home_req = bot.session.await_args.args[1]
    kb_labels = [btn.text for row in home_req.reply_markup.keyboard for btn in row]
    assert len(home_req.reply_markup.keyboard) == 3
    assert len(home_req.reply_markup.keyboard[0]) == 3
    assert "🌐 Сайт" in kb_labels
    assert not any(
        bad in label for label in kb_labels for bad in ("Журнал", "Настройки", "Статистика", "QR-код")
    )

    # 2. Unbound owner clicking "sub" gets helpful guidance instead of "Доступ закрыт"
    await dp.feed_update(
        bot,
        Update.model_validate(
            {
                "update_id": 101,
                "callback_query": {
                    "id": "cb1",
                    "from": {"id": 1, "first_name": "Owner", "is_bot": False},
                    "chat_instance": "c",
                    "data": "sub",
                    "message": {
                        "message_id": 2,
                        "chat": {"id": 1, "type": "private"},
                        "date": 1001,
                        "text": "menu",
                    },
                },
            }
        ),
    )
    sub_req = bot.session.await_args.args[1]
    assert "не привязан" in sub_req.text and "Доступ закрыт" not in sub_req.text

    # 3. Tapping bottom ReplyKeyboard "👥 Пользователи" shows unified 2-column list
    await dp.feed_update(
        bot,
        Update.model_validate(
            {
                "update_id": 102,
                "message": {
                    "message_id": 3,
                    "chat": {"id": 1, "type": "private"},
                    "date": 1002,
                    "text": "👥 Пользователи",
                    "from": {"id": 1, "first_name": "Owner", "is_bot": False},
                },
            }
        ),
    )
    list_req = bot.session.await_args.args[1]
    assert "⚪" not in list_req.text and "→ не привязан" not in list_req.text
    btn_texts = [btn.text for row in list_req.reply_markup.inline_keyboard for btn in row]
    assert "denis" in btn_texts and "⛔ max" in btn_texts
    assert all("⚪" not in text for text in btn_texts)
    cb_data = [
        btn.callback_data
        for row in list_req.reply_markup.inline_keyboard
        for btn in row
        if btn.callback_data
    ]
    assert "bind_pick:denis" in cb_data and "bind_pick:max" in cb_data
    assert len(list_req.reply_markup.inline_keyboard[0]) == 2

    # 4. Stranger /start persists join request in SQLite; survives router restart; bind requires confirmation
    await dp.feed_update(
        bot,
        Update.model_validate(
            {
                "update_id": 103,
                "message": {
                    "message_id": 4,
                    "chat": {"id": 777, "type": "private"},
                    "date": 1003,
                    "text": "/start",
                    "from": {"id": 777, "first_name": "Denis", "username": "denis_tg", "is_bot": False},
                },
            }
        ),
    )
    owner_notif = bot.session.await_args_list[-2].args[1]
    assert owner_notif.chat_id == 1 and "Заявка на доступ" in owner_notif.text
    user_reply = bot.session.await_args_list[-1].args[1]
    assert user_reply.chat_id == 777 and "Доступ закрыт" in user_reply.text

    # Simulate container restart by instantiating a brand-new router over the same SQLite DB
    dp = router(cfg, db, panel, SimpleNamespace(summary="ok"), AsyncMock())

    # Queue screen shows persisted request from SQLite
    await dp.feed_update(
        bot,
        Update.model_validate(
            {
                "update_id": 104,
                "callback_query": {
                    "id": "cb4a",
                    "from": {"id": 1, "first_name": "Owner", "is_bot": False},
                    "chat_instance": "c",
                    "data": "reqs:0",
                    "message": {
                        "message_id": 5,
                        "chat": {"id": 1, "type": "private"},
                        "date": 1004,
                        "text": "req",
                    },
                },
            }
        ),
    )
    assert "@denis_tg" in bot.session.await_args.args[1].text

    # Pick existing client -> confirmation preview (no DB mutation yet)
    await dp.feed_update(
        bot,
        Update.model_validate(
            {
                "update_id": 1041,
                "callback_query": {
                    "id": "cb4b",
                    "from": {"id": 1, "first_name": "Owner", "is_bot": False},
                    "chat_instance": "c",
                    "data": "req_ask_bind:777:denis",
                    "message": {
                        "message_id": 5,
                        "chat": {"id": 1, "type": "private"},
                        "date": 1004,
                        "text": "req",
                    },
                },
            }
        ),
    )
    assert not await db.rows("SELECT 1 FROM users WHERE uid=777")
    confirm_msg = bot.session.await_args.args[1]
    assert "Подтверждение привязки" in confirm_msg.text
    go_req_cb = next(
        btn.callback_data
        for row in confirm_msg.reply_markup.inline_keyboard
        for btn in row
        if btn.callback_data and btn.callback_data.startswith("req_go:")
    )

    # Confirm binding -> binds user and marks join_requests.state='approved'
    await dp.feed_update(
        bot,
        Update.model_validate(
            {
                "update_id": 1042,
                "callback_query": {
                    "id": "cb4c",
                    "from": {"id": 1, "first_name": "Owner", "is_bot": False},
                    "chat_instance": "c",
                    "data": go_req_cb,
                    "message": {
                        "message_id": 5,
                        "chat": {"id": 1, "type": "private"},
                        "date": 1004,
                        "text": "confirm",
                    },
                },
            }
        ),
    )
    rows = await db.rows("SELECT uid,username,email FROM users WHERE uid=777")
    assert rows and rows[0]["email"] == "denis" and rows[0]["username"] == "denis_tg"
    jr = await db.rows("SELECT state FROM join_requests WHERE uid=777")
    assert jr and jr[0]["state"] == "approved"

    # 5. Bound user tapping "👤 Моя подписка" gets sub URL + Happ/v2rayN open button + copy button
    await dp.feed_update(
        bot,
        Update.model_validate(
            {
                "update_id": 105,
                "message": {
                    "message_id": 6,
                    "chat": {"id": 777, "type": "private"},
                    "date": 1005,
                    "text": "👤 Моя подписка",
                    "from": {"id": 777, "first_name": "Denis", "username": "denis_tg", "is_bot": False},
                },
            }
        ),
    )
    user_sub = bot.session.await_args.args[1]
    assert user_sub.photo.data.startswith(b"\x89PNG")
    assert "https://sub.example.org/s/sub1" in user_sub.caption
    urls = [
        btn.url
        for row in user_sub.reply_markup.inline_keyboard
        for btn in row
        if btn.url
    ]
    assert "https://sub.example.org/s/sub1" in urls

    # 6. Owner tapping "📢 Рассылка" -> message -> preview -> confirm delivers to uid 777
    await dp.feed_update(
        bot,
        Update.model_validate(
            {
                "update_id": 106,
                "message": {
                    "message_id": 7,
                    "chat": {"id": 1, "type": "private"},
                    "date": 1006,
                    "text": "📢 Рассылка",
                    "from": {"id": 1, "first_name": "Owner", "is_bot": False},
                },
            }
        ),
    )
    assert "получателей: 1" in bot.session.await_args.args[1].text

    await dp.feed_update(
        bot,
        Update.model_validate(
            {
                "update_id": 107,
                "message": {
                    "message_id": 8,
                    "chat": {"id": 1, "type": "private"},
                    "date": 1007,
                    "text": "Обновите подписку!",
                    "from": {"id": 1, "first_name": "Owner", "is_bot": False},
                },
            }
        ),
    )
    preview = bot.session.await_args.args[1]
    go_cb = next(
        btn.callback_data
        for row in preview.reply_markup.inline_keyboard
        for btn in row
        if btn.callback_data and btn.callback_data.startswith("bcast_go:")
    )

    await dp.feed_update(
        bot,
        Update.model_validate(
            {
                "update_id": 108,
                "callback_query": {
                    "id": "cb8",
                    "from": {"id": 1, "first_name": "Owner", "is_bot": False},
                    "chat_instance": "c",
                    "data": go_cb,
                    "message": {
                        "message_id": 9,
                        "chat": {"id": 1, "type": "private"},
                        "date": 1008,
                        "text": "preview",
                    },
                },
            }
        ),
    )
    assert any(
        getattr(call.args[1], "chat_id", None) == 777
        and "Обновите подписку!" in getattr(call.args[1], "text", "")
        for call in bot.session.await_args_list
    )

    # 7. Tapping "➕ Пригласить" ReplyKeyboard opens Invite prompt (not ValueError)
    await db.change("inbounds", [1])
    await dp.feed_update(
        bot,
        Update.model_validate(
            {
                "update_id": 109,
                "message": {
                    "message_id": 10,
                    "chat": {"id": 1, "type": "private"},
                    "date": 1009,
                    "text": "➕ Пригласить",
                    "from": {"id": 1, "first_name": "Owner", "is_bot": False},
                },
            }
        ),
    )
    assert "Приглашение" in bot.session.await_args.args[1].text
    await panel.http.aclose()


async def test_partial_bundle_skips_rotation(db, tmp_path, monkeypatch):
    key = pyrage.x25519.Identity.generate()
    cfgfile = tmp_path / "config.toml"
    cfgfile.write_text(
        f'recipient="{key.to_public()}"\n'
        + "\n".join(f'[{name}]\nname="{name}"' for name in ("master", "node-de"))
    )
    cfg = SimpleNamespace(data_dir=tmp_path, backup_config=cfgfile, owner_id=1)
    await db.change("attempts", 1)
    job = backup.Backups(db, AsyncMock(), cfg)

    async def collect_raw(host, path):
        if host["name"] == "node-de":
            raise OSError("node-de down")
        with tarfile.open(path, "w:gz") as tar:
            data = b"ok"
            info = tarfile.TarInfo(name="etc/x-ui/x-ui.db")
            info.size = len(data)
            tar.addfile(info, BytesIO(data))

    monkeypatch.setattr(backup, "collect_raw", collect_raw)
    job.transfer = AsyncMock(return_value="ref1")
    job.rotate = AsyncMock()
    await job.run()
    assert job.transfer.await_count == 3
    job.rotate.assert_not_awaited()
    assert "⚠️ node-de" in job.last_report and "ротация пропущена" in job.last_report


async def test_aes256_zip_bundle_with_password(db, tmp_path, monkeypatch):
    import pyzipper

    hosts = ("master", "node-fi")
    cfgfile = tmp_path / "config.toml"
    cfgfile.write_text(
        'zip_password = "StrongTestPass!2026"\n'
        + "\n".join(f'[{name}]\nname="{name}"' for name in hosts)
    )
    cfg = SimpleNamespace(data_dir=tmp_path, backup_config=cfgfile, owner_id=1)
    job = backup.Backups(db, AsyncMock(), cfg)

    async def collect_raw(host, path):
        with tarfile.open(path, "w:gz") as tar:
            data = f"secret-{host['name']}".encode()
            info = tarfile.TarInfo(name="etc/x-ui/x-ui.db")
            info.size = len(data)
            info.mode = 0o600
            tar.addfile(info, BytesIO(data))

    monkeypatch.setattr(backup, "collect_raw", collect_raw)
    captured = {}

    async def fake_transfer(target, path, digest, remove=None):
        if path and "zip_bytes" not in captured:
            captured["name"] = path.name
            captured["zip_bytes"] = path.read_bytes()
        return path.name if path else None

    job.transfer = AsyncMock(side_effect=fake_transfer)
    await job.run()
    assert captured["name"].startswith("sally-vpn-") and captured["name"].endswith(".zip")

    # Wrong password must fail
    with (
        pyzipper.AESZipFile(BytesIO(captured["zip_bytes"]), "r") as zf,
        pytest.raises(RuntimeError),
    ):
        zf.read("master/etc/x-ui/x-ui.db", pwd=b"wrong")

    # Correct password decrypts every configured host folder.
    with pyzipper.AESZipFile(BytesIO(captured["zip_bytes"]), "r") as zf:
        zf.setpassword(b"StrongTestPass!2026")
        assert set(zf.namelist()) == {f"{h}/etc/x-ui/x-ui.db" for h in hosts}
        assert zf.read("node-fi/etc/x-ui/x-ui.db") == b"secret-node-fi"


async def test_platform_instructions_and_self_rotate(db):
    from aiogram import Bot
    from aiogram.types import Update

    from vps_bot.access import identity
    from vps_bot.bot import router
    from vps_bot.panel import Panel

    current_sub = {"subId": "oldsub1111"}

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path.endswith("/clients/get"):
            return httpx.Response(
                200,
                json={
                    "success": True,
                    "obj": {
                        "client": {
                            "id": "u1",
                            "email": "friend",
                            "subId": current_sub["subId"],
                            "tgId": 55,
                            "enable": True,
                        },
                        "inboundIds": [1],
                    },
                },
            )
        if req.url.path.endswith("/clients/sally-rotate-sub-id"):
            import json as _json

            payload = _json.loads(req.content)
            assert payload["email"] == "friend"
            assert payload["expectedIdentity"] == identity(current_sub)
            current_sub["subId"] = payload["subId"]
            return httpx.Response(200, json={"success": True, "obj": {"nodePending": False}})
        return httpx.Response(404, json={"success": False})

    panel = Panel("https://panel.example.org", "tok", transport=httpx.MockTransport(handler))
    await approve_invite(db, panel, 55, "friend_tg", "friend")

    bot = Bot("123456:example")
    bot.session = AsyncMock()
    cfg = SimpleNamespace(
        owner_id=1, subscription_base="https://sub.example.org/s/", backup_config=None
    )
    dp = router(cfg, db, panel, SimpleNamespace(summary="ok"), AsyncMock())

    # 1. Platform instructions menu + iOS guide
    await dp.feed_update(
        bot,
        Update.model_validate(
            {
                "update_id": 200,
                "callback_query": {
                    "id": "h1",
                    "from": {"id": 55, "first_name": "Friend", "is_bot": False},
                    "chat_instance": "c",
                    "data": "help:ios",
                    "message": {
                        "message_id": 1,
                        "chat": {"id": 55, "type": "private"},
                        "date": 1000,
                        "text": "help",
                    },
                },
            }
        ),
    )
    assert "App Store" in bot.session.await_args.args[1].text

    # 2. Self-rotate confirmation -> confirm -> updates subId and sends new QR/link
    await dp.feed_update(
        bot,
        Update.model_validate(
            {
                "update_id": 201,
                "callback_query": {
                    "id": "r1",
                    "from": {"id": 55, "first_name": "Friend", "is_bot": False},
                    "chat_instance": "c",
                    "data": "self_rotate_ask",
                    "message": {
                        "message_id": 1,
                        "chat": {"id": 55, "type": "private"},
                        "date": 1001,
                        "text": "sub",
                    },
                },
            }
        ),
    )
    ask_msg = bot.session.await_args.args[1]
    assert current_sub["subId"] == "oldsub1111"
    go_cb = next(
        btn.callback_data
        for row in ask_msg.reply_markup.inline_keyboard
        for btn in row
        if btn.callback_data and btn.callback_data.startswith("self_rotate_go:")
    )

    await dp.feed_update(
        bot,
        Update.model_validate(
            {
                "update_id": 202,
                "callback_query": {
                    "id": "r2",
                    "from": {"id": 55, "first_name": "Friend", "is_bot": False},
                    "chat_instance": "c",
                    "data": go_cb,
                    "message": {
                        "message_id": 1,
                        "chat": {"id": 55, "type": "private"},
                        "date": 1002,
                        "text": "confirm",
                    },
                },
            }
        ),
    )
    done_msg = bot.session.await_args.args[1]
    assert current_sub["subId"] != "oldsub1111"
    assert done_msg.photo.data.startswith(b"\x89PNG")
    assert current_sub["subId"] in done_msg.caption
    await panel.http.aclose()


async def test_online_badges_sally_json_toggle_and_persistent_cleanup(db):
    import json as _json

    from aiogram import Bot
    from aiogram.types import Update

    from vps_bot.bot import router
    from vps_bot.panel import Panel

    sally_state = {"auto_json": False, "assign_calls": []}
    online_now = ["alice"]

    def handler(req: httpx.Request) -> httpx.Response:
        path = req.url.path.split("/panel/api/")[1]
        if path == "inbounds/list":
            return httpx.Response(
                200,
                json={
                    "success": True,
                    "obj": [
                        {
                            "id": 1,
                            "remark": "DE",
                            "enable": True,
                            "settings": _json.dumps(
                                {
                                    "clients": [
                                        {"email": "bob", "enable": True},
                                        {"email": "alice", "enable": True},
                                        {"email": "disabled_u", "enable": False},
                                    ]
                                }
                            ),
                        }
                    ],
                },
            )
        if path == "clients/get":
            email = req.url.params.get("email")
            return httpx.Response(
                200,
                json={
                    "success": True,
                    "obj": {
                        "client": {
                            "id": "u1",
                            "email": email,
                            "subId": "sub-" + email,
                            "tgId": 55 if email == "alice" else 0,
                            "enable": email != "disabled_u",
                        },
                        "inboundIds": [1],
                    },
                },
            )
        if path == "clients/onlines":
            return httpx.Response(200, json={"success": True, "obj": list(online_now)})
        if path == "sub-balancers/sally/data":
            return httpx.Response(
                200,
                json={
                    "success": True,
                    "obj": {
                        "people": [{"id": 10, "email": "alice"}, {"id": 11, "email": "bob"}],
                        "profiles": [
                            {"id": 1, "remark": "🇪🇺 Автовыбор", "enabled": True, "clients": [10]}
                        ],
                        "autoJsonByClient": {"10": sally_state["auto_json"], "11": False},
                    },
                },
            )
        if path == "sub-balancers/sally/assign":
            body = _json.loads(req.content)
            sally_state["assign_calls"].append(body)
            if "autoJson" in body:
                sally_state["auto_json"] = bool(body["autoJson"])
            return httpx.Response(200, json={"success": True, "obj": ""})
        return httpx.Response(404, json={"success": False})

    panel = Panel("https://panel.example.org", "tok", transport=httpx.MockTransport(handler))
    await approve_invite(db, panel, 55, "alice_tg", "alice")

    bot = Bot("123456:example")
    msg_seq = {"n": 500}

    async def fake_session(_bot, method, **_kwargs):
        msg_seq["n"] += 1
        return SimpleNamespace(message_id=msg_seq["n"], photo=[])

    bot.session = AsyncMock(side_effect=fake_session)
    cfg = SimpleNamespace(
        owner_id=1, subscription_base="https://sub.example.org/s/", backup_config=None
    )
    dp = router(cfg, db, panel, SimpleNamespace(summary="ok"), AsyncMock())

    # 1. Owner opens client list -> sees online count, 🟢 for alice, ⚪ for bob, ⛔ for disabled_u
    await dp.feed_update(
        bot,
        Update.model_validate(
            {
                "update_id": 300,
                "message": {
                    "message_id": 1,
                    "chat": {"id": 1, "type": "private"},
                    "date": 1000,
                    "text": "👥 Клиенты",
                    "from": {"id": 1, "first_name": "Owner", "is_bot": False},
                },
            }
        ),
    )
    users_msg = bot.session.await_args.args[1]
    assert "🟢 В сети: 1" in users_msg.text
    labels = [b.text for row in users_msg.reply_markup.inline_keyboard for b in row]
    assert any(lbl.startswith("🟢 alice") for lbl in labels)
    assert any(lbl.startswith("⚪ bob") for lbl in labels)
    assert any(lbl.startswith("⛔ disabled_u") for lbl in labels)
    assert not any("Главное меню" in lbl for lbl in labels)

    # 2. User opens "👤 Подписка" -> compact 3 rows, includes Auto-JSON toggle, no duplicate Help button
    await dp.feed_update(
        bot,
        Update.model_validate(
            {
                "update_id": 301,
                "message": {
                    "message_id": 2,
                    "chat": {"id": 55, "type": "private"},
                    "date": 1001,
                    "text": "👤 Подписка",
                    "from": {"id": 55, "first_name": "Alice", "is_bot": False},
                },
            }
        ),
    )
    sub_msg = bot.session.await_args.args[1]
    assert len(sub_msg.reply_markup.inline_keyboard) == 3
    assert "Штатная подписка" in sub_msg.caption
    sub_btns = [b.text for row in sub_msg.reply_markup.inline_keyboard for b in row]
    assert "⚡ Авто-JSON: ВЫКЛ" in sub_btns
    assert not any("Инструкции" in b for b in sub_btns)

    # 3. User taps "self_json" -> toggles in 3x-ui (without add/remove) and edits caption in place
    await dp.feed_update(
        bot,
        Update.model_validate(
            {
                "update_id": 302,
                "callback_query": {
                    "id": "j1",
                    "from": {"id": 55, "first_name": "Alice", "is_bot": False},
                    "chat_instance": "c",
                    "data": "self_json",
                    "message": {
                        "message_id": 502,
                        "chat": {"id": 55, "type": "private"},
                        "date": 1002,
                        "photo": [
                            {
                                "file_id": "f1",
                                "file_unique_id": "u1",
                                "width": 100,
                                "height": 100,
                            }
                        ],
                        "caption": sub_msg.caption,
                    },
                },
            }
        ),
    )
    assert sally_state["assign_calls"] == [{"email": "alice", "autoJson": True}]
    edit_req = bot.session.await_args.args[1]
    assert type(edit_req).__name__ == "EditMessageCaption"
    assert "Авто-JSON" in edit_req.caption

    # 4. Callback "home" deletes screen instead of spawning a fake inline menu
    await dp.feed_update(
        bot,
        Update.model_validate(
            {
                "update_id": 303,
                "callback_query": {
                    "id": "h_close",
                    "from": {"id": 1, "first_name": "Owner", "is_bot": False},
                    "chat_instance": "c",
                    "data": "home",
                    "message": {
                        "message_id": 501,
                        "chat": {"id": 1, "type": "private"},
                        "date": 1003,
                        "text": "screen",
                    },
                },
            }
        ),
    )
    assert type(bot.session.await_args.args[1]).__name__ == "DeleteMessage"

    # 5. Anchor message ID survives router restart and gets deleted on next /start
    await dp.feed_update(
        bot,
        Update.model_validate(
            {
                "update_id": 304,
                "message": {
                    "message_id": 10,
                    "chat": {"id": 1, "type": "private"},
                    "date": 1004,
                    "text": "/start",
                    "from": {"id": 1, "first_name": "Owner", "is_bot": False},
                },
            }
        ),
    )
    _, saved_anchor = await db.chat_ui_get(1)
    assert isinstance(saved_anchor, int)
    dp2 = router(cfg, db, panel, SimpleNamespace(summary="ok"), AsyncMock())
    await dp2.feed_update(
        bot,
        Update.model_validate(
            {
                "update_id": 305,
                "message": {
                    "message_id": 11,
                    "chat": {"id": 1, "type": "private"},
                    "date": 1005,
                    "text": "/start",
                    "from": {"id": 1, "first_name": "Owner", "is_bot": False},
                },
            }
        ),
    )
    deleted_ids = [
        call.args[1].message_id
        for call in bot.session.await_args_list
        if type(call.args[1]).__name__ == "DeleteMessage"
    ]
    assert saved_anchor in deleted_ids

    # 6. Inbounds screen shows Sally auto-select profile + Auto-JSON default toggle and applies on new client
    await dp2.feed_update(
        bot,
        Update.model_validate(
            {
                "update_id": 306,
                "message": {
                    "message_id": 12,
                    "chat": {"id": 1, "type": "private"},
                    "date": 1006,
                    "text": "🔌 Инбаунды",
                    "from": {"id": 1, "first_name": "Owner", "is_bot": False},
                },
            }
        ),
    )
    ib_msg = bot.session.await_args.args[1]
    ib_cbs = [
        b.callback_data
        for row in ib_msg.reply_markup.inline_keyboard
        for b in row
        if b.callback_data
    ]
    assert "toggle_sp:1" in ib_cbs and "toggle_sjson" in ib_cbs

    for idx, cb in enumerate(("toggle:1", "toggle_sp:1", "toggle_sjson"), start=307):
        await dp2.feed_update(
            bot,
            Update.model_validate(
                {
                    "update_id": idx,
                    "callback_query": {
                        "id": f"ib{idx}",
                        "from": {"id": 1, "first_name": "Owner", "is_bot": False},
                        "chat_instance": "c",
                        "data": cb,
                        "message": {
                            "message_id": 510,
                            "chat": {"id": 1, "type": "private"},
                            "date": 1000 + idx,
                            "text": "ib",
                        },
                    },
                }
            ),
        )
    s_after = await db.settings()
    assert s_after.inbounds == [1]
    assert s_after.sally_profiles == [1]
    assert s_after.sally_auto_json is True

    # 7. Owner client card has 🎯 Автовыбор and toggles profile assignment via Sally assign API
    await dp2.feed_update(
        bot,
        Update.model_validate(
            {
                "update_id": 310,
                "callback_query": {
                    "id": "card55",
                    "from": {"id": 1, "first_name": "Owner", "is_bot": False},
                    "chat_instance": "c",
                    "data": "card:55",
                    "message": {
                        "message_id": 511,
                        "chat": {"id": 1, "type": "private"},
                        "date": 1010,
                        "text": "users",
                    },
                },
            }
        ),
    )
    card_msg = bot.session.await_args.args[1]
    prof_cb = next(
        b.callback_data
        for row in card_msg.reply_markup.inline_keyboard
        for b in row
        if b.callback_data and b.callback_data.startswith("sally_prof:")
    )
    await dp2.feed_update(
        bot,
        Update.model_validate(
            {
                "update_id": 311,
                "callback_query": {
                    "id": "prof55",
                    "from": {"id": 1, "first_name": "Owner", "is_bot": False},
                    "chat_instance": "c",
                    "data": prof_cb,
                    "message": {
                        "message_id": 512,
                        "chat": {"id": 1, "type": "private"},
                        "date": 1011,
                        "text": "card",
                    },
                },
            }
        ),
    )
    prof_msg = bot.session.await_args.args[1]
    sp_cb = next(
        b.callback_data
        for row in prof_msg.reply_markup.inline_keyboard
        for b in row
        if b.callback_data and b.callback_data.startswith("sp_t:1:")
    )
    sally_state["assign_calls"].clear()
    await dp2.feed_update(
        bot,
        Update.model_validate(
            {
                "update_id": 312,
                "callback_query": {
                    "id": "spt55",
                    "from": {"id": 1, "first_name": "Owner", "is_bot": False},
                    "chat_instance": "c",
                    "data": sp_cb,
                    "message": {
                        "message_id": 513,
                        "chat": {"id": 1, "type": "private"},
                        "date": 1012,
                        "text": "prof",
                    },
                },
            }
        ),
    )
    assert sally_state["assign_calls"] == [{"email": "alice", "remove": [1]}]
    await panel.http.aclose()


async def test_broadcast_media_photo_video_gif(db, tmp_path):
    """Owner can preview and send photo, video, and GIF broadcasts with captions."""
    from types import SimpleNamespace
    from unittest.mock import AsyncMock

    from aiogram import Bot
    from aiogram.methods import SendAnimation, SendPhoto, SendVideo
    from aiogram.types import Update
    from sqlalchemy import text

    from vps_bot.bot import router

    async with db.write() as c:
        await c.execute(
            text("INSERT INTO users(uid,username,email,identity) VALUES(777,'bob','bob','id-bob')")
        )

    cfg = SimpleNamespace(
        owner_id=1,
        subscription_base="https://sub.example/s",
        monitor_targets=(),
        backup_targets=(),
        local_backup_dir=tmp_path,
        drive_folder_id="",
    )
    panel = SimpleNamespace()
    dp = router(cfg, db, panel, monitor=None, reschedule=AsyncMock(), backups=None)

    bot = Bot("123456:ABCDEF")
    bot.session = AsyncMock()
    bot.session.side_effect = lambda _bot, method, timeout=None: SimpleNamespace(
        message_id=999, text="ok"
    )

    # 1. Start broadcast -> send photo with caption -> preview -> send to 777
    await dp.feed_update(
        bot,
        Update.model_validate(
            {
                "update_id": 401,
                "message": {
                    "message_id": 1,
                    "chat": {"id": 1, "type": "private"},
                    "date": 2001,
                    "text": "📢 Рассылка",
                    "from": {"id": 1, "first_name": "Owner", "is_bot": False},
                },
            }
        ),
    )
    await dp.feed_update(
        bot,
        Update.model_validate(
            {
                "update_id": 402,
                "message": {
                    "message_id": 2,
                    "chat": {"id": 1, "type": "private"},
                    "date": 2002,
                    "photo": [
                        {"file_id": "ph_small", "file_unique_id": "u1", "width": 90, "height": 90},
                        {"file_id": "ph_large", "file_unique_id": "u2", "width": 800, "height": 600},
                    ],
                    "caption": "Скрин обновления",
                    "from": {"id": 1, "first_name": "Owner", "is_bot": False},
                },
            }
        ),
    )
    preview_call = bot.session.await_args.args[1]
    assert isinstance(preview_call, SendPhoto)
    assert preview_call.photo == "ph_large"
    assert "Скрин обновления" in (preview_call.caption or "")
    go_cb = next(
        btn.callback_data
        for row in preview_call.reply_markup.inline_keyboard
        for btn in row
        if btn.callback_data and btn.callback_data.startswith("bcast_go:")
    )

    await dp.feed_update(
        bot,
        Update.model_validate(
            {
                "update_id": 403,
                "callback_query": {
                    "id": "cb403",
                    "from": {"id": 1, "first_name": "Owner", "is_bot": False},
                    "chat_instance": "c",
                    "data": go_cb,
                    "message": {
                        "message_id": 999,
                        "chat": {"id": 1, "type": "private"},
                        "date": 2003,
                        "photo": [
                            {"file_id": "ph_large", "file_unique_id": "u2", "width": 800, "height": 600}
                        ],
                    },
                },
            }
        ),
    )
    assert any(
        isinstance(call.args[1], SendPhoto)
        and call.args[1].chat_id == 777
        and call.args[1].photo == "ph_large"
        and "Скрин обновления" in (call.args[1].caption or "")
        for call in bot.session.await_args_list
    )

    # 2. Test-on-self with GIF (animation)
    await dp.feed_update(
        bot,
        Update.model_validate(
            {
                "update_id": 404,
                "callback_query": {
                    "id": "cb404",
                    "from": {"id": 1, "first_name": "Owner", "is_bot": False},
                    "chat_instance": "c",
                    "data": "bcast_test",
                    "message": {"message_id": 5, "chat": {"id": 1, "type": "private"}, "date": 2004, "text": "x"},
                },
            }
        ),
    )
    await dp.feed_update(
        bot,
        Update.model_validate(
            {
                "update_id": 405,
                "message": {
                    "message_id": 6,
                    "chat": {"id": 1, "type": "private"},
                    "date": 2005,
                    "animation": {
                        "file_id": "gif_123",
                        "file_unique_id": "gu1",
                        "width": 320,
                        "height": 240,
                        "duration": 3,
                    },
                    "caption": "Гифка!",
                    "from": {"id": 1, "first_name": "Owner", "is_bot": False},
                },
            }
        ),
    )
    assert any(
        isinstance(call.args[1], SendAnimation)
        and call.args[1].chat_id == 1
        and call.args[1].animation == "gif_123"
        and "Гифка!" in (call.args[1].caption or "")
        for call in bot.session.await_args_list
    )

    # 3. Test-on-self with Video
    await dp.feed_update(
        bot,
        Update.model_validate(
            {
                "update_id": 406,
                "callback_query": {
                    "id": "cb406",
                    "from": {"id": 1, "first_name": "Owner", "is_bot": False},
                    "chat_instance": "c",
                    "data": "bcast_test",
                    "message": {"message_id": 7, "chat": {"id": 1, "type": "private"}, "date": 2006, "text": "x"},
                },
            }
        ),
    )
    await dp.feed_update(
        bot,
        Update.model_validate(
            {
                "update_id": 407,
                "message": {
                    "message_id": 8,
                    "chat": {"id": 1, "type": "private"},
                    "date": 2007,
                    "video": {
                        "file_id": "vid_456",
                        "file_unique_id": "vu1",
                        "width": 1280,
                        "height": 720,
                        "duration": 10,
                    },
                    "from": {"id": 1, "first_name": "Owner", "is_bot": False},
                },
            }
        ),
    )
    assert any(
        isinstance(call.args[1], SendVideo)
        and call.args[1].chat_id == 1
        and call.args[1].video == "vid_456"
        for call in bot.session.await_args_list
    )
