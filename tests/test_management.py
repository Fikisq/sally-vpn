import asyncio
import json
from types import SimpleNamespace
from unittest.mock import AsyncMock

import httpx
import pytest
from aiogram import Bot
from aiogram.types import Update

from vps_bot.access import Denied, account, approve_invite, identity
from vps_bot.bot import router
from vps_bot.db import Store
from vps_bot.management import Conflict, binding, rotate_client_sub_id
from vps_bot.panel import Panel, PanelError


def button(msg, prefix):
    callbacks = [
        btn.callback_data
        for row in msg.reply_markup.inline_keyboard
        for btn in row
        if btn.callback_data
    ]
    assert all(len(value.encode()) <= 64 for value in callbacks)
    return next(value for value in callbacks if value.startswith(prefix))


@pytest.fixture
async def flow(db, request):
    records = {
        name: {
            "email": name,
            "subId": "demo-" + name,
            "enable": True,
            "tgId": 0,
            "totalGB": 5 * 2**30,
        }
        for name in ("denis", "second", "other")
    }
    writes = []
    sally_auto = {"denis": False}
    online = ["denis"]
    state = SimpleNamespace(
        records=records,
        writes=writes,
        sally_auto=sally_auto,
        online=online,
        pending=False,
        timeout=False,
        readback_timeout=False,
        timeout_before_write=False,
    )
    fail_next_read = False

    def respond(request):
        nonlocal fail_next_read
        path = request.url.path.split("/panel/api/")[1]
        if path == "clients/get":
            if fail_next_read:
                fail_next_read = False
                raise httpx.ReadTimeout("verification")
            obj = {"client": records[request.url.params["email"]], "inboundIds": [7, 8]}
        elif path == "clients/add":
            payload = json.loads(request.content)
            client = payload["client"]
            records[client["email"]] = {**client, "id": 121, "subId": "generated", "createdAt": 111}
            obj = None
        elif path == "clients/del":
            assert request.method == "POST"
            old = request.url.params["email"]
            writes.append({"delete": old})
            if state.timeout:
                raise httpx.ReadTimeout("delete")
            del records[old]
            obj = {"nodePending": state.pending}
        elif path in ("clients/update", "clients/sally-rotate-sub-id"):
            assert request.method == "POST"
            patch = json.loads(request.content)
            if path == "clients/sally-rotate-sub-id":
                email = patch.pop("email")
                if patch.pop("expectedIdentity") != identity(records[email]):
                    return httpx.Response(409, json={"success": False})
            else:
                email = request.url.params["email"]
            writes.append(patch)
            if state.timeout_before_write:
                raise httpx.ReadTimeout("before update")
            records[email].update(patch)
            fail_next_read = state.readback_timeout
            if state.timeout:
                raise httpx.ReadTimeout("test")
            obj = {"nodePending": state.pending}
        elif path == "inbounds/list":
            obj = [{"id": 7, "remark": "Games"}, {"id": 8, "remark": "FI"}]
        elif path == "clients/traffic/denis":
            obj = {"up": 2**30, "down": 2**31}
        elif path == "clients/onlines":
            assert request.method == "POST"
            obj = list(state.online)
        elif path == "sub-balancers/sally/data":
            people = [{"id": i + 1, "email": email} for i, email in enumerate(records)]
            by_id = {
                str(p["id"]): bool(sally_auto.get(p["email"], False))
                for p in people
            }
            obj = {"people": people, "profiles": [], "autoJsonByClient": by_id}
        elif path == "sub-balancers/sally/assign":
            assert request.method == "POST"
            body = json.loads(request.content)
            assert "add" not in body and "remove" not in body
            sally_auto[body["email"]] = bool(body["autoJson"])
            obj = ""
        else:
            raise AssertionError(path)
        return httpx.Response(200, json={"success": True, "obj": obj})

    panel = Panel("https://test.invalid", "test", httpx.MockTransport(respond))
    state.panel = panel
    generated = getattr(request, "param", False)
    if generated:
        await db.change("inbounds", [7, 8])
    client = await approve_invite(db, panel, 2, "@another_name", None if generated else "denis")
    state.old = client["email"]
    bot = Bot("123456:example")
    bot.session = AsyncMock()
    state.session = bot.session
    dp = router(
        SimpleNamespace(owner_id=1, subscription_base="https://test.invalid/sub"),
        db,
        panel,
        None,
        None,
    )

    async def send(action="", uid=1, body=None):
        sender = {"id": uid, "is_bot": False, "first_name": "Demo", "username": "Owner"}
        msg = {
            "message_id": 1,
            "date": 1000,
            "chat": {"type": "private", "id": uid},
            "from": sender,
            "text": body or "Menu",
        }
        data = (
            {"message": msg}
            if body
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

    state.send = send
    state.card = await send(button(await send("users"), "card:"))

    async def approve(action, body=None):
        preview = await send(button(state.card, action + ":"))
        if body:
            preview = await send(body=body)
        return await send(button(preview, "confirm:"))

    state.approve = approve
    yield state
    await panel.http.aclose()


async def test_stats_and_delivery(flow):
    assert "@another_name" in flow.card.text and "denis" in flow.card.text
    stats = await flow.send(button(flow.card, "stats:"))
    assert "Games" in stats.text and "3.00 / 5.0" in stats.text
    await flow.approve("send")
    delivery = flow.session.await_args_list[-2].args[1]
    assert delivery.chat_id == 2 and delivery.text == "https://test.invalid/sub/demo-denis"
    assert delivery.protect_content and not flow.writes


async def test_owner_only_and_replay(flow):
    op = button(flow.card, "rotate:")
    assert "закрыт" in (await flow.send(op, uid=2)).text
    confirm = button(await flow.send(op), "confirm:")
    assert "закрыт" in (await flow.send(confirm, uid=2)).text
    assert not flow.writes
    await flow.send(confirm)
    await flow.send(confirm)
    assert len(flow.writes) == 1 and set(flow.writes[0]) == {"subId"}
    assert (await flow.send("sub", uid=2)).caption.endswith(flow.writes[0]["subId"])
    assert "устарела" in (await flow.send(op)).text


async def test_rebind_and_unlink(flow, db):
    await flow.approve("rebind", "second")
    assert (await flow.send("sub", uid=2)).caption.endswith("/demo-second")
    assert "устарела" in (await flow.send(button(flow.card, "block:"))).text
    flow.card = await flow.send("card:2")
    await flow.approve("unlink")
    assert not await db.rows("SELECT * FROM users")
    assert not await db.rows("SELECT * FROM invites WHERE uid=2")
    await approve_invite(db, flow.panel, 2, "another_name", "other")
    assert not flow.writes


async def test_conflicts(flow, db):
    await approve_invite(db, flow.panel, 3, "alice", "other")
    for client in ("other", "second"):
        flow.records["second"]["tgId"] = 300
        await flow.send(button(flow.card, "rebind:"))
        assert "конфликт" in (await flow.send(body=client)).text
    assert (await account(db, flow.panel, 2))["client"]["email"] == "denis"


async def test_block_and_enable(flow, db):
    await flow.approve("block")
    with pytest.raises(Denied):
        await account(db, flow.panel, 2)
    flow.card = await flow.send("card:2")
    await flow.approve("unblock")
    assert flow.writes == [{"enable": False}, {"enable": True}]
    assert (await account(db, flow.panel, 2))["client"]["enable"]


@pytest.mark.parametrize("failure", ["pending", "timeout"])
async def test_uncertain_update(flow, failure):
    setattr(flow, failure, True)
    result = await flow.approve("rotate")
    assert "⚠" in result.text
    assert len(flow.writes) == 1
    assert (await flow.send("sub", uid=2)).caption.endswith(flow.writes[0]["subId"])


async def test_changed_during_confirmation(flow):
    confirm = button(await flow.send(button(flow.card, "send:")), "confirm:")
    flow.records["denis"]["subId"] = "changed"
    assert "конфликт" in (await flow.send(confirm)).text
    assert not flow.writes


async def test_cancel_stale_confirmation(flow):
    confirm = button(await flow.send(button(flow.card, "block:")), "confirm:")
    await flow.send(body="/cancel")
    assert "устарела" in (await flow.send(confirm)).text
    assert not flow.writes


async def test_external_rotation_requires_owner_review(flow, db):
    flow.records["denis"]["subId"] = "external"
    with pytest.raises(Denied):
        await account(db, flow.panel, 2)
    flow.card = await flow.send("card:2")
    await flow.approve("rebind", "denis")
    assert (await flow.send("sub", uid=2)).caption.endswith("/external")
    assert not flow.writes


@pytest.mark.parametrize("flow", [True], indirect=True)
async def test_cleanup_after_confirmation(flow, db):
    await flow.send(button(flow.card, "rebind:"))
    preview = await flow.send(body="denis")
    assert "необратимо" in preview.text and flow.old in preview.text
    assert not flow.writes
    action = button(preview, "confirm:")
    result = await flow.send(action)
    assert "подтвердила удаление" in result.text
    assert flow.old not in flow.records
    sub_resp = await flow.send("sub", uid=2)
    assert sub_resp.photo.data.startswith(b"\x89PNG")
    assert "https://test.invalid/sub/demo-denis" in sub_resp.caption
    await flow.send(action)
    flow.card = await flow.send("card:2")
    await flow.approve("rebind", "second")
    assert flow.writes == [{"delete": flow.old}]
    assert "denis" in flow.records
    assert (await db.rows("SELECT bot_origin FROM users"))[0]["bot_origin"] is None


@pytest.mark.parametrize("flow", [True], indirect=True)
@pytest.mark.parametrize("case", ["replaced", "timeout", "pending", "owner", "changed_sub"])
async def test_uncertain_cleanup(flow, case):
    if case == "replaced":
        flow.records[flow.old]["id"] = 122
    if case == "owner":
        flow.records[flow.old]["tgId"] = 0
    if case == "changed_sub":
        flow.records[flow.old]["subId"] = "different"
    flow.timeout = case == "timeout"
    flow.pending = case == "pending"
    result = await flow.approve("rebind", "denis")
    assert "не подтверждено" in result.text
    assert (await flow.send("sub", uid=2)).caption.endswith("/demo-denis")
    if case in ("timeout", "pending"):
        assert flow.writes == [{"delete": flow.old}]
    else:
        assert not flow.writes


@pytest.mark.parametrize("flow", [True], indirect=True)
async def test_rebind_cancel_and_changed_target(flow):
    await flow.send(button(flow.card, "rebind:"))
    preview = await flow.send(body="denis")
    await flow.send(body="/cancel")
    await flow.send(button(preview, "confirm:"))
    await flow.send(button(flow.card, "rebind:"))
    preview = await flow.send(body="denis")
    flow.records["denis"]["subId"] = "changed"
    await flow.send(button(preview, "confirm:"))
    assert not flow.writes
    assert (await flow.send("sub", uid=2)).caption.endswith("/generated")


@pytest.mark.parametrize("flow", [True], indirect=True)
async def test_keep_origin_after_rotate(flow):
    await flow.approve("rotate")
    flow.card = await flow.send("card:2")
    await flow.approve("rebind", "denis")
    assert flow.writes[-1] == {"delete": flow.old}


@pytest.mark.parametrize("flow", [True], indirect=True)
async def test_no_deletion_same_record(flow):
    await flow.approve("rebind", flow.old)
    assert not flow.writes


def test_confirm_store_single_use_ttl_and_bound():
    from vps_bot.management import ConfirmStore

    store = ConfirmStore(max_size=2, default_ttl=10.0)
    k1 = store.issue("a", "payload-a")
    k2 = store.issue("b", "payload-b")
    k3 = store.issue("c", "payload-c")
    # Oldest entry ("a") evicted by max_size=2
    assert store.consume("a", k1) == (False, None)
    assert store.consume("b", "wrong-token") == (False, None)
    assert store.consume("c", k3) == (True, "payload-c")
    # Single-use: second consume fails
    assert store.consume("c", k3) == (False, None)
    # Expired ticket fails
    expired = store.issue("d", "old", ttl=-1.0)
    assert store.consume("d", expired) == (False, None)
    assert k2 != k3


@pytest.mark.parametrize("flow", [False], indirect=True)
async def test_self_rotate_reconciles_local_db_on_panel_timeout(flow):
    # Simulate 3x-ui mutating subId before raising a timeout PanelError on response.
    flow.timeout = True
    ask = await flow.send("self_rotate_ask", uid=2)
    go_cb = button(ask, "self_rotate_go:")
    resp = await flow.send(go_cb, uid=2)
    # Local DB must still reconcile with the new subId so user is NOT locked out!
    assert "Новая ссылка готова" in resp.caption
    assert "синхронизируется" in resp.caption
    sub_resp = await flow.send("sub", uid=2)
    assert flow.records["denis"]["subId"] in sub_resp.caption


async def test_rotation_recovers_after_failed_readback_on_next_subscription(flow, db):
    flow.timeout = flow.readback_timeout = True
    go_cb = button(await flow.send("self_rotate_ask", uid=2), "self_rotate_go:")
    response = await flow.send(go_cb, uid=2)
    assert "Не удалось подтвердить" in response.text
    assert await db.rows("SELECT uid FROM subscription_rotations WHERE uid=2")

    rotated = flow.records["denis"]["subId"]
    flow.records["denis"]["subId"] = "different-change-in-panel"
    with pytest.raises(Denied):
        await account(db, flow.panel, 2)
    flow.records["denis"]["subId"] = rotated

    reopened = Store(db.path)
    try:
        rec = await account(reopened, flow.panel, 2)
        assert rec["client"]["subId"] == flow.records["denis"]["subId"]
    finally:
        await reopened.engine.dispose()
    assert not await db.rows("SELECT uid FROM subscription_rotations WHERE uid=2")
    assert len(flow.writes) == 1
    assert flow.records["denis"]["subId"] in (await flow.send("sub", uid=2)).caption


async def test_pending_rotation_retries_the_same_link_if_panel_kept_old_link(flow, db):
    row = await binding(db, "2")
    flow.timeout_before_write = True
    _, confirmed, uncertain = await rotate_client_sub_id(db, flow.panel, row)
    assert not confirmed and uncertain
    assert (await account(db, flow.panel, 2))["client"]["subId"] == "demo-denis"
    flow.timeout_before_write = False
    _, confirmed, uncertain = await rotate_client_sub_id(db, flow.panel, row)
    assert confirmed and not uncertain
    assert len(flow.writes) == 2 and flow.writes[0] == flow.writes[1]


async def test_simultaneous_rotations_cannot_write_two_links(flow, db, monkeypatch):
    row = await binding(db, "2")
    reached_update = asyncio.Event()
    finish_update = asyncio.Event()
    call = flow.panel.call

    async def delayed_call(path, *args, **kwargs):
        if path == "clients/sally-rotate-sub-id":
            reached_update.set()
            await finish_update.wait()
        return await call(path, *args, **kwargs)

    monkeypatch.setattr(flow.panel, "call", delayed_call)
    first = asyncio.create_task(rotate_client_sub_id(db, flow.panel, row))
    try:
        await asyncio.wait_for(reached_update.wait(), timeout=3)
        with pytest.raises(Conflict):
            await rotate_client_sub_id(db, flow.panel, row, self_service=True)
    finally:
        finish_update.set()
        _, confirmed, uncertain = await first
    assert confirmed and not uncertain
    with pytest.raises(Conflict):
        await rotate_client_sub_id(db, flow.panel, row)
    assert len(flow.writes) == 1


async def test_timed_out_rotation_cannot_overwrite_a_newer_link(flow, db, monkeypatch):
    row = await binding(db, "2")
    path = "clients/sally-rotate-sub-id"
    call = flow.panel.call
    late = None

    async def delay_first_rotation(endpoint, *args, **kwargs):
        nonlocal late
        if endpoint == path and late is None:
            late = kwargs["json"]
            raise PanelError("write timeout")
        return await call(endpoint, *args, **kwargs)

    monkeypatch.setattr(flow.panel, "call", delay_first_rotation)
    _, confirmed, uncertain = await rotate_client_sub_id(db, flow.panel, row)
    assert not confirmed and uncertain
    _, confirmed, uncertain = await rotate_client_sub_id(db, flow.panel, row)
    assert confirmed and not uncertain
    assert flow.records["denis"]["subId"] == late["subId"]

    _, confirmed, uncertain = await rotate_client_sub_id(db, flow.panel, await binding(db, "2"))
    assert confirmed and not uncertain
    latest = flow.records["denis"]["subId"]
    assert latest != late["subId"]
    with pytest.raises(PanelError):
        await call(path, "POST", json=late)
    assert (await account(db, flow.panel, 2))["client"]["subId"] == latest


async def test_owner_card_actions_reconcile_pending_rotation(flow, db):
    # 1. User triggers a rotation whose readback times out while owner already has card open
    flow.timeout = flow.readback_timeout = True
    go_cb = button(await flow.send("self_rotate_ask", uid=2), "self_rotate_go:")
    await flow.send(go_cb, uid=2)
    assert await db.rows("SELECT uid FROM subscription_rotations WHERE uid=2")

    flow.timeout = flow.readback_timeout = False
    stats = await flow.send(button(flow.card, "stats:"))
    assert "Games" in stats.text
    assert not await db.rows("SELECT uid FROM subscription_rotations WHERE uid=2")

    # 2. Second timed-out rotation: owner directly sends link from previously opened card
    flow.card = await flow.send("card:2")
    flow.timeout = flow.readback_timeout = True
    go_cb = button(await flow.send("self_rotate_ask", uid=2), "self_rotate_go:")
    await flow.send(go_cb, uid=2)
    flow.timeout = flow.readback_timeout = False

    await flow.approve("send")
    delivery = flow.session.await_args_list[-2].args[1]
    assert delivery.chat_id == 2
    assert delivery.text.endswith("/" + flow.records["denis"]["subId"])
    assert not await db.rows("SELECT uid FROM subscription_rotations WHERE uid=2")

