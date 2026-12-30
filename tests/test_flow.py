import asyncio
from contextlib import asynccontextmanager
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pyrage
import pytest
from aiogram import Bot
from aiogram.types import Update, User

from vps_bot import backup
from vps_bot.access import approve_invite
from vps_bot.bot import router
from vps_bot.panel import PanelError


async def test_bot_flow(db):
    bot = Bot("123456:example")
    bot.session = AsyncMock()
    api = AsyncMock()
    api.client.return_value = {"client": {"email": "old", "subId": "demo"}, "inboundIds": [1]}
    owner = SimpleNamespace(owner_id=1, subscription_base="https://example.org/sub/")
    dp = router(owner, db, api, None, AsyncMock())

    async def send(uid, action=None, body=None):
        sender = {"id": uid, "is_bot": False, "first_name": "Demo", "username": "Alice"}
        msg = {
            "message_id": 1,
            "date": 1000,
            "chat": {"type": "private", "id": uid},
            "from": sender,
            "text": body or "Menu",
        }
        data = (
            {"message": msg}
            if not action
            else {
                "callback_query": {
                    "id": "a",
                    "from": sender,
                    "chat_instance": "z",
                    "message": msg,
                    "data": action,
                }
            }
        )
        await dp.feed_update(bot, Update.model_validate({"update_id": 22, **data}))
        return bot.session.await_args.args[1]

    bot.session.return_value = User(id=100, is_bot=True, first_name="Demo", username="testbot")
    # Invite screen shows only shared bot link (no personal token link)
    invite_screen = await send(1, "new")
    assert "https://t.me/testbot" in invite_screen.text
    assert "?start=" not in invite_screen.text

    # Even /start <token> from an unapproved user goes to approval queue, not auto-activation
    result = await send(2, body="/start some_legacy_token")
    assert "Доступ закрыт" in result.text
    assert not await db.rows("SELECT 1 FROM users WHERE uid=2")
    reqs = await db.rows("SELECT state FROM join_requests WHERE uid=2")
    assert len(reqs) == 1 and reqs[0]["state"] == "pending"

    # Owner approves and links user 2 to existing client "old"
    confirm_msg = await send(1, "req_ask_bind:2:old")
    go_cb = next(
        btn.callback_data
        for row in confirm_msg.reply_markup.inline_keyboard
        for btn in row
        if btn.callback_data and btn.callback_data.startswith("req_go:")
    )
    await send(1, go_cb)
    assert await db.rows("SELECT 1 FROM users WHERE uid=2 AND email='old'")
    assert (await send(2, "qr")).photo.data.startswith(b"\x89PNG")
    assert "Доступ закрыт" in (await send(2, "settings")).text
    api.call.assert_not_called()


async def test_join_decisions_are_serialized_until_approval_commits(db, monkeypatch):
    bot = Bot("123456:example")
    bot.session = AsyncMock()
    panel_read = asyncio.Event()
    resume_read = asyncio.Event()
    denial_started = asyncio.Event()

    async def client(email):
        panel_read.set()
        await resume_read.wait()
        return {"client": {"email": email, "subId": "demo"}, "inboundIds": [1]}

    subscription_lock = db.subscription_lock

    def observe_denial_lock(uid):
        denial_started.set()
        return subscription_lock(uid)

    panel = SimpleNamespace(client=client)
    owner = SimpleNamespace(owner_id=1, subscription_base="https://example.org/sub/")
    dp = router(owner, db, panel, None, AsyncMock())
    async with db.write() as conn:
        await conn.exec_driver_sql(
            "INSERT INTO join_requests(uid,username,state,created_at,updated_at) VALUES(2,'alice','pending',1,1)"
        )

    async def click(update_id, action):
        owner = {"id": 1, "is_bot": False, "first_name": "Owner"}
        await dp.feed_update(
            bot,
            Update.model_validate(
                {
                    "update_id": update_id,
                    "callback_query": {
                        "id": str(update_id),
                        "from": owner,
                        "chat_instance": "z",
                        "data": action,
                        "message": {
                            "message_id": update_id,
                            "date": 1000,
                            "chat": {"type": "private", "id": 1},
                            "text": "Test",
                        },
                    },
                }
            ),
        )
        return bot.session.await_args.args[1]

    def confirmation(message):
        return message.reply_markup.inline_keyboard[0][0].callback_data

    approve = confirmation(await click(1, "req_ask_bind:2:existing"))
    approval = asyncio.create_task(click(2, approve))
    try:
        await asyncio.wait_for(panel_read.wait(), 3)
        deny = confirmation(await click(3, "req_ask_deny:2"))
        monkeypatch.setattr(db, "subscription_lock", observe_denial_lock)
        denial = asyncio.create_task(click(4, deny))
        await asyncio.wait_for(denial_started.wait(), 3)
        assert (await db.rows("SELECT state FROM join_requests WHERE uid=2"))[0]["state"] == "pending"
        resume_read.set()
        await asyncio.wait_for(asyncio.gather(approval, denial), 3)
    finally:
        resume_read.set()
        await approval

    assert (await db.rows("SELECT state FROM join_requests WHERE uid=2"))[0]["state"] == "approved"
    assert await db.rows("SELECT 1 FROM users WHERE uid=2 AND email='existing'")
    assert not await db.rows("SELECT 1 FROM audit WHERE event='join_request.denied 2'")
    assert not any(
        "Запрос на доступ отклонён" in (getattr(call.args[1], "text", None) or "")
        for call in bot.session.await_args_list
    )


async def test_join_request_notified_at_only_updated_after_owner_delivery(db):
    bot = Bot("123456:example")
    fail_owner = True
    owner_delivered = 0

    async def fake_session(_bot, method, **_kwargs):
        nonlocal owner_delivered
        if getattr(method, "chat_id", None) == 1:
            if fail_owner:
                raise OSError("telegram unavailable")
            owner_delivered += 1
        return SimpleNamespace(message_id=1)

    bot.session = AsyncMock(side_effect=fake_session)
    dp = router(SimpleNamespace(owner_id=1), db, AsyncMock(), None, AsyncMock())

    async def send_start(update_id):
        await dp.feed_update(
            bot,
            Update.model_validate(
                {
                    "update_id": update_id,
                    "message": {
                        "message_id": update_id,
                        "date": 1000 + update_id,
                        "chat": {"type": "private", "id": 2},
                        "from": {"id": 2, "is_bot": False, "first_name": "Demo", "username": "Alice"},
                        "text": "/start",
                    },
                }
            ),
        )

    await send_start(1)
    assert owner_delivered == 0
    row = (await db.rows("SELECT state,notified_at FROM join_requests WHERE uid=2"))[0]
    assert row["state"] == "pending" and row["notified_at"] == 0

    fail_owner = False
    await send_start(2)
    assert owner_delivered == 1
    row = (await db.rows("SELECT state,notified_at FROM join_requests WHERE uid=2"))[0]
    assert row["state"] == "pending" and row["notified_at"] > 0

    # Immediate repeat within 600s is throttled once owner delivery succeeded
    await send_start(3)
    assert owner_delivered == 1


async def test_parallel_start_sends_single_join_notification(db):
    bot = Bot("123456:example")
    owner_sending = asyncio.Event()
    release_owner = asyncio.Event()
    owner_calls = 0

    async def fake_session(_bot, method, **_kwargs):
        nonlocal owner_calls
        if getattr(method, "chat_id", None) == 1:
            owner_calls += 1
            owner_sending.set()
            await release_owner.wait()
        return SimpleNamespace(message_id=1)

    bot.session = AsyncMock(side_effect=fake_session)
    dp = router(SimpleNamespace(owner_id=1), db, AsyncMock(), None, AsyncMock())

    def make_start(update_id):
        return Update.model_validate(
            {
                "update_id": update_id,
                "message": {
                    "message_id": update_id,
                    "date": 1000 + update_id,
                    "chat": {"type": "private", "id": 2},
                    "from": {"id": 2, "is_bot": False, "first_name": "Demo", "username": "Alice"},
                    "text": "/start",
                },
            }
        )

    first = asyncio.create_task(dp.feed_update(bot, make_start(1)))
    try:
        await asyncio.wait_for(owner_sending.wait(), 3)
        await dp.feed_update(bot, make_start(2))
        assert owner_calls == 1
    finally:
        release_owner.set()
        await first
    assert owner_calls == 1


async def test_owner_denied_and_unexpected_error_logging(db, caplog):
    bot = Bot("123456:example")
    bot.session = AsyncMock(return_value=SimpleNamespace(message_id=1))
    api = AsyncMock()
    api.client.return_value = {"client": {"email": "old", "subId": "demo"}, "inboundIds": [1]}
    api.inbounds_info.side_effect = RuntimeError("secret-detail")
    await approve_invite(db, api, 2, "alice", "old")

    dp = router(
        SimpleNamespace(owner_id=1, subscription_base="https://example.org/sub/"),
        db,
        api,
        None,
        AsyncMock(),
    )

    async def click_owner(update_id, data):
        await dp.feed_update(
            bot,
            Update.model_validate(
                {
                    "update_id": update_id,
                    "callback_query": {
                        "id": str(update_id),
                        "from": {"id": 1, "is_bot": False, "first_name": "Owner", "username": "owner"},
                        "chat_instance": "z",
                        "data": data,
                        "message": {
                            "message_id": update_id,
                            "date": 1000,
                            "chat": {"type": "private", "id": 1},
                            "text": "Menu",
                        },
                    },
                }
            ),
        )
        return bot.session.await_args.args[1]

    denied_reply = await click_owner(1, "bind_self:old")
    assert "Операция отклонена" in denied_reply.text
    assert "Доступ закрыт" not in denied_reply.text

    with caplog.at_level("WARNING", logger="vps_bot.bot"):
        err_reply = await click_owner(2, "inbounds")
    assert "Ошибка операции" in err_reply.text
    assert "Handler failed (inbounds): RuntimeError" in caplog.text
    assert "secret-detail" not in caplog.text


async def test_partial(db):
    await db.change("inbounds", [1, 2])
    api = AsyncMock()
    api.client.return_value = {"client": {"tgId": 12, "subId": "example"}, "inboundIds": [1]}

    async def create_client(_path, _method, *, json):
        api.client.return_value["client"]["email"] = json["client"]["email"]

    api.call.side_effect = create_client
    with pytest.raises(PanelError):
        await approve_invite(db, api, 12, "alice")
    assert not await db.rows("SELECT * FROM users")
    api.client.return_value["inboundIds"] = [1, 2]
    await approve_invite(db, api, 12, "alice")
    api.call.assert_awaited_once()


async def test_stream(monkeypatch, tmp_path):
    data = b"test" * 100000
    out = tmp_path / "test.tar.gz"

    @asynccontextmanager
    async def process(*args, **kwargs):
        stream = asyncio.StreamReader()
        stream.feed_data(data)
        stream.feed_eof()
        yield SimpleNamespace(stdout=stream, exit_status=0, wait_closed=AsyncMock())

    @asynccontextmanager
    async def connect(host):
        yield SimpleNamespace(create_process=process)

    monkeypatch.setattr(backup, "connect", connect)
    await asyncio.wait_for(backup.collect_raw({}, out), timeout=10)
    assert out.read_bytes() == data


async def test_configured_hosts_including_new_node(db, tmp_path, monkeypatch):
    import tarfile
    from io import BytesIO

    key = pyrage.x25519.Identity.generate()
    hosts = ("master", "node-de", "node-nl", "node-fi", "new-node")
    cfgfile = tmp_path / "config.toml"
    cfgfile.write_text(
        f'recipient="{key.to_public()}"\n' + "\n".join(f"[{name}]\nname=\"{name}\"" for name in hosts)
    )
    cfg = SimpleNamespace(data_dir=tmp_path, backup_config=cfgfile, owner_id=1)
    job = backup.Backups(db, AsyncMock(), cfg)

    async def collect_raw(host, path):
        with tarfile.open(path, "w:gz") as tar:
            data = f"data-{host['name']}".encode()
            info = tarfile.TarInfo(name="etc/test.conf")
            info.size = len(data)
            tar.addfile(info, BytesIO(data))

    monkeypatch.setattr(backup, "collect_raw", collect_raw)
    captured = {}

    async def fake_transfer(target, path, digest, remove=None):
        if path and "archive" not in captured:
            captured["name"] = path.name
            captured["archive"] = path.read_bytes()
        return "file"

    job.transfer = AsyncMock(side_effect=fake_transfer)
    await job.run()
    assert job.transfer.await_count == 3
    assert len(await db.rows("SELECT * FROM deliveries")) == 3
    assert captured["name"].startswith("sally-vpn-") and captured["name"].endswith(".tar.gz.age")
    decrypted = pyrage.decrypt(captured["archive"], [key])
    with tarfile.open(fileobj=BytesIO(decrypted), mode="r:gz") as tar:
        names = set(tar.getnames())
    assert names == {f"{h}/etc/test.conf" for h in hosts}
