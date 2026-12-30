import asyncio

import httpx
import pytest

from vps_bot.access import Denied, RequestHandled, account, approve_invite, deny_join_request
from vps_bot.db import Store
from vps_bot.panel import Panel, PanelError


class Stub:
    def __init__(self):
        self.posts = 0
        self.record = {"client": {"email": "old", "subId": "test"}, "inboundIds": [4]}

    async def client(self, email):
        return self.record

    async def call(self, path, method, json):
        self.posts += 1
        self.record = {**json, "client": {**json["client"], "subId": "test"}}
        raise PanelError("timeout")


async def test_existing(db):
    api = Stub()
    await approve_invite(db, api, 1, "@ALICE", "old")
    await db.change("inbounds", [1])
    assert (await account(db, api, 1))["inboundIds"] == [4]
    assert not api.posts
    with pytest.raises(Denied):
        await account(db, api, 2)
    with pytest.raises(Denied):
        await approve_invite(db, api, 2, "other", "old")
    api.record["client"]["subId"] = "different"
    with pytest.raises(Denied):
        await account(db, api, 1)


async def test_double(db):
    api = Stub()
    await db.change("inbounds", [2])
    a, b = await asyncio.gather(*(approve_invite(db, api, 1, "alice") for _ in range(2)))
    assert api.posts == 1
    assert a == b
    assert len(await db.rows("SELECT * FROM users")) == 1


async def test_approval_resumes_after_uncertain_creation_and_readback(db):
    class UncertainCreation(Stub):
        async def client(self, email):
            if self.fail_read:
                self.fail_read = False
                raise PanelError("readback timeout")
            return await super().client(email)

    api = UncertainCreation()
    api.fail_read = True
    await db.change("inbounds", [2])
    with pytest.raises(PanelError):
        await approve_invite(db, api, 17, "Alice")
    pending = await db.rows("SELECT * FROM invites")
    assert len(pending) == 1 and pending[0]["state"] == "pending"

    with pytest.raises(Denied):
        await approve_invite(db, api, 17, "Alice", "different@example.invalid")
    client = await approve_invite(db, api, 17, "Alice")
    assert client["email"] == pending[0]["email"]
    assert await approve_invite(db, api, 17, "Alice") == client
    assert (await account(db, api, 17))["client"] == client
    assert api.posts == 1


async def test_declined_request_cannot_be_approved_by_a_stale_confirmation(db):
    async with db.write() as conn:
        await conn.exec_driver_sql(
            "INSERT INTO join_requests(uid,username,state,created_at,updated_at) VALUES(17,'alice','pending',1,1)"
        )
    await deny_join_request(db, 17)
    with pytest.raises(RequestHandled):
        await approve_invite(db, None, 17, "alice", "old", join_request=True)
    assert not await db.rows("SELECT 1 FROM invites WHERE uid=17")
    assert not await db.rows("SELECT 1 FROM users WHERE uid=17")


async def test_join_decision_and_binding_commit_together(db):
    async with db.write() as conn:
        await conn.exec_driver_sql(
            "INSERT INTO join_requests(uid,username,state,created_at,updated_at) VALUES(17,'alice','pending',1,1)"
        )
    other_store = Store(db.path)

    class ConcurrentDenial(Stub):
        async def client(self, email):
            if self.lookup_started:
                # Another Store does not share the process-local lock.
                await deny_join_request(other_store, 17)
            self.lookup_started = True
            return await super().client(email)

    api = ConcurrentDenial()
    api.lookup_started = False
    try:
        with pytest.raises(RequestHandled):
            await approve_invite(db, api, 17, "alice", "old", join_request=True)
    finally:
        await other_store.engine.dispose()
    assert not await db.rows("SELECT 1 FROM users WHERE uid=17")
    assert (await db.rows("SELECT state FROM join_requests WHERE uid=17"))[0]["state"] == "denied"
    assert (await db.rows("SELECT state FROM invites WHERE uid=17"))[0]["state"] == "pending"


async def test_pending_new_invite_resumes_after_username_change(db):
    class UncertainCreation(Stub):
        async def client(self, email):
            if self.fail_read:
                self.fail_read = False
                raise PanelError("readback timeout")
            return await super().client(email)

    api = UncertainCreation()
    api.fail_read = True
    await db.change("inbounds", [2])
    with pytest.raises(PanelError):
        await approve_invite(db, api, 21, "alice_old")
    pending = (await db.rows("SELECT * FROM invites WHERE uid=21"))[0]
    assert pending["state"] == "pending"

    client = await approve_invite(db, api, 21, "alice_new")
    assert client["email"] == pending["email"]
    assert api.posts == 1
    assert (await db.rows("SELECT username FROM users WHERE uid=21"))[0]["username"] == "alice_new"
    assert (await db.rows("SELECT username,state FROM invites WHERE uid=21"))[0] == {
        "username": "alice_new",
        "state": "done",
    }


async def test_stale_pending_bind_invite_allows_rebind_and_switch_to_new(db):
    class MultiClientStub(Stub):
        def __init__(self):
            super().__init__()
            self.fail_once = False
            self.clients = {
                "old": {"client": {"email": "old", "subId": "sub-old"}, "inboundIds": [4]},
                "other": {"client": {"email": "other", "subId": "sub-other"}, "inboundIds": [4]},
            }

        async def client(self, email):
            if self.fail_once:
                self.fail_once = False
                raise PanelError("timeout")
            return self.clients[email]

        async def call(self, path, method, json):
            self.posts += 1
            created = {**json, "client": {**json["client"], "subId": f"sub-{self.posts}"}}
            self.clients[json["client"]["email"]] = created
            return created

    api = MultiClientStub()
    await db.change("inbounds", [2])

    # Reserve a pending bind on "old" that fails on completion readback
    orig_client = api.client
    calls = 0

    async def fail_second(email):
        nonlocal calls
        calls += 1
        if calls == 2:
            raise PanelError("readback failed")
        return await orig_client(email)

    api.client = fail_second
    with pytest.raises(PanelError):
        await approve_invite(db, api, 31, "bob_old", "old")
    api.client = orig_client
    assert (await db.rows("SELECT state,email FROM invites WHERE uid=31"))[0] == {
        "state": "pending",
        "email": "old",
    }

    # Owner switches to a different client after user changed username
    bound = await approve_invite(db, api, 31, "bob_new", "other")
    assert bound["email"] == "other"
    assert (await db.rows("SELECT email,username FROM users WHERE uid=31"))[0] == {
        "email": "other",
        "username": "bob_new",
    }

    # Reserve a pending bind for uid=32, then switch to creating a brand-new client
    calls = 0
    api.client = fail_second
    with pytest.raises(PanelError):
        await approve_invite(db, api, 32, "carol", "old")
    api.client = orig_client

    created = await approve_invite(db, api, 32, "carol")
    assert created["email"].startswith("tg-")
    assert api.posts == 1
    assert (await db.rows("SELECT email FROM users WHERE uid=32"))[0]["email"] == created["email"]


async def test_panel():
    async def respond(r):
        assert r.url.path == "/base/panel/api/clients/get"
        return httpx.Response(
            200, json={"success": True, "obj": {"client": {"email": "old", "subId": "demo"}}}
        )

    p = Panel("https://example.org/base", "test", httpx.MockTransport(respond))
    assert (await p.client("old"))["client"]["subId"] == "demo"
    await p.http.aclose()
