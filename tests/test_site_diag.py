import json

import httpx
import pytest

from vps_bot.site_diag import (
    InvalidTargetError,
    build_ephemeral_xray_config,
    call_deepseek_triage,
    classify_network_domains,
    detect_block_signals,
    extract_url_and_note,
    filter_exportable_outbounds,
    format_owner_diag_message,
    resolve_public_ips,
    select_probe_exits,
)


def test_extract_url_and_note_parses_domain_and_comment():
    url, note = extract_url_and_note("reader.example.com не грузятся картинки на финке")
    assert url == "https://reader.example.com/"
    assert "картинки" in note

    url2, note2 = extract_url_and_note("не работает https://Stories.Example.com/ru/book/123?a=1 403 ошибка")
    assert url2 == "https://stories.example.com/ru/book/123?a=1"
    assert "403" in note2


@pytest.mark.parametrize(
    "bad",
    [
        "",
        "просто текст без ссылки",
        "http://127.0.0.1/admin",
        "http://localhost:8080/",
        "https://router.local/",
        "ftp://example.com/file",
        "https://example.com:22/",
        "http://diag:8090/check",
    ],
)
def test_extract_url_rejects_unsafe_targets(bad):
    with pytest.raises(InvalidTargetError):
        extract_url_and_note(bad)


def test_resolve_public_ips_blocks_private_resolution(monkeypatch):
    def fake_getaddrinfo(host, port, type=0):
        return [(2, 1, 6, "", ("127.0.0.1", 0))]

    monkeypatch.setattr("vps_bot.site_diag.socket.getaddrinfo", fake_getaddrinfo)
    with pytest.raises(InvalidTargetError):
        resolve_public_ips("evil-rebind.example.com")


def test_filter_exportable_outbounds_strips_inbounds_and_internal_tags():
    raw_cfg = {
        "inbounds": [
            {
                "port": 443,
                "streamSettings": {"realitySettings": {"privateKey": "SUPER_SECRET_KEY"}},
            }
        ],
        "outbounds": [
            {"tag": "direct", "protocol": "freedom"},
            {"tag": "blocked", "protocol": "blackhole"},
            {"tag": "dns_out", "protocol": "dns"},
            {"tag": "warp-masque", "protocol": "masque"},
            {"tag": "relay-нидерланды", "protocol": "vless"},
            {"tag": "relay-германия", "protocol": "vless"},
            {"tag": "sub2-vless", "protocol": "vless"},
            {"tag": "internal-api", "protocol": "freedom"},
        ],
    }
    exported = filter_exportable_outbounds(raw_cfg)
    tags = [o["tag"] for o in exported]
    assert tags == ["direct", "warp-masque", "relay-нидерланды", "relay-германия", "sub2-vless"]
    assert "SUPER_SECRET_KEY" not in json.dumps(exported)

    exits = select_probe_exits(exported, max_exits=4)
    assert [tag for _, tag in exits] == ["direct", "relay-нидерланды", "warp-masque", "sub2-vless"]


def test_build_ephemeral_xray_config_binds_loopback_socks_and_blocks_private():
    outbounds = [
        {"tag": "direct", "protocol": "freedom"},
        {"tag": "warp-masque", "protocol": "masque"},
    ]
    cfg = build_ephemeral_xray_config(outbounds, [("direct", 18081), ("warp-masque", 18082)])
    assert len(cfg["inbounds"]) == 2
    assert all(ib["listen"] == "127.0.0.1" and ib["protocol"] == "socks" for ib in cfg["inbounds"])
    assert [ib["port"] for ib in cfg["inbounds"]] == [18081, 18082]
    rules = cfg["routing"]["rules"]
    assert rules[0]["outboundTag"] == "blocked"
    assert "127.0.0.0/8" in rules[0]["ip"]
    assert any(r.get("outboundTag") == "warp-masque" for r in rules)


def test_classify_network_domains_groups_assets_and_filters_noise():
    events = [
        {"url": "https://reader.example.com/ru", "resource_type": "document", "status": 200, "bytes": 15000, "elapsed_ms": 120},
        {"url": "https://api.assets-cdn.example.org/api/items", "resource_type": "fetch", "status": 200, "bytes": 8000, "elapsed_ms": 95},
        {"url": "https://img2.media-cdn.example.net/cover.jpg", "resource_type": "image", "status": 403, "bytes": 500, "elapsed_ms": 210},
        {"url": "https://img3.static-cdn.example.org/p1.webp", "resource_type": "image", "status": 200, "bytes": 85000, "elapsed_ms": 340},
        {"url": "https://mc.yandex.ru/watch/123", "resource_type": "script", "status": 200, "bytes": 2000, "elapsed_ms": 50},
        {"url": "https://ads.betweendigital.com/bid", "resource_type": "xhr", "status": 0, "error": "net::ERR_FAILED", "elapsed_ms": 40},
    ]
    res = classify_network_domains(events, "https://reader.example.com/")
    ext_hosts = [d["domain"] for d in res["external"]]
    assert "api.assets-cdn.example.org" in ext_hosts
    assert "img2.media-cdn.example.net" in ext_hosts
    assert "img3.static-cdn.example.org" in ext_hosts
    assert "mc.yandex.ru" not in ext_hosts
    assert "ads.betweendigital.com" not in ext_hosts
    assert res["ignored_noise_count"] == 2
    assert [d["domain"] for d in res["failed"]] == ["img2.media-cdn.example.net"]
    assert "domain:example.com" in res["suggested_route_domains"]
    assert "domain:example.net" in res["suggested_route_domains"]
    assert "domain:example.org" in res["suggested_route_domains"]


def test_detect_block_signals_catches_ddos_guard_geoblock_and_cloudflare():
    s1 = detect_block_signals(
        403,
        {"server": "ddos-guard"},
        '<script src="/.well-known/ddos-guard/geoblocked.js"></script><title>Код ошибки 1020</title>',
    )
    assert "behind_ddos_guard" in s1
    assert "ddos_guard_geoblock" in s1
    assert "http_403" in s1

    s2 = detect_block_signals(
        403,
        {"server": "cloudflare", "cf-ray": "abc-HEL", "cf-mitigated": "challenge"},
        "<title>Just a moment...</title>",
    )
    assert "cloudflare_challenge" in s2
    assert "cf_mitigated:challenge" in s2


async def test_call_deepseek_triage_valid_and_graceful_failure():
    ok_body = {
        "choices": [
            {
                "message": {
                    "content": json.dumps(
                        {
                            "summary_ru": "Финляндия режется DDoS-Guard 1020, через relay всё работает.",
                            "cause": "geo_block",
                            "recommended_outbound": "balancer",
                            "domains_to_route": [
                                "domain:remanga.org",
                                "domain:reimg.org",
                                "domain:google.com",
                                "not a domain!",
                            ],
                            "confidence": "high",
                            "user_reply_ru": "Добавим сайт в обход, скоро заработает.",
                        }
                    )
                }
            }
        ]
    }

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(lambda _req: httpx.Response(200, json=ok_body))
    ) as client:
        res = await call_deepseek_triage({"host": "remanga.org"}, "sk-test", client=client)
    assert res is not None
    assert res["cause"] == "geo_block"
    assert res["domains_to_route"] == ["domain:remanga.org", "domain:reimg.org"]

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(lambda _req: httpx.Response(500, text="boom"))
    ) as bad_client:
        res2 = await call_deepseek_triage({"host": "remanga.org"}, "sk-test", client=bad_client)
    assert res2 is None

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(
            lambda _req: httpx.Response(200, json={"choices": [{"message": {"content": "not json"}}]})
        )
    ) as malformed_client:
        res3 = await call_deepseek_triage({"host": "remanga.org"}, "sk-test", client=malformed_client)
    assert res3 is None


def test_format_owner_diag_message_handles_missing_triage_and_limits():
    many = [f"domain:cdn{i}.example-long-host-{i}.org" for i in range(40)]
    report = {
        "host": "remanga.org",
        "target_url": "https://remanga.org/",
        "user_note": "не грузятся картинки",
        "exits": [
            {"label": "FI direct", "ok": False, "status": 403, "elapsed_ms": 140, "block_signals": ["ddos_guard_geoblock"]},
            {"label": "relay", "ok": True, "status": 200, "elapsed_ms": 480, "block_signals": []},
        ],
        "network": {"suggested_route_domains": many, "failed": [{"domain": "img.reimg.org"}]},
    }
    body, copy_text = format_owner_diag_message(
        report,
        None,
        reporter="@bob (bob)",
        scope="🇫🇮 Финляндия",
        req_id=7,
    )
    assert len(body) <= 4000
    assert len(copy_text) <= 256
    assert "FI direct" in body
    assert "relay" in body
    assert "img.reimg.org" in body


def test_classify_network_domains_filters_yastatic_and_merges_csp_cdns():
    events = [
        {"url": "https://remanga.org/", "resource_type": "document", "status": 200, "bytes": 15000, "elapsed_ms": 120},
        {"url": "https://yastatic.net/s3/bundle.js", "resource_type": "script", "status": 200, "bytes": 50000, "elapsed_ms": 90},
        {"url": "https://polyfill-fastly.io/v3/polyfill.min.js", "resource_type": "script", "status": 200, "bytes": 1000, "elapsed_ms": 50},
    ]
    csp = "default-src 'self'; img-src 'self' https://img.reimg.org https://img3.reimg2.org https://yastatic.net"
    res = classify_network_domains(events, "https://remanga.org/", csp_header=csp)
    ext_hosts = [d["domain"] for d in res["external"]]
    assert "yastatic.net" not in ext_hosts
    assert "polyfill-fastly.io" not in ext_hosts
    assert "img.reimg.org" in res["csp_domains"]
    assert "domain:reimg.org" in res["suggested_route_domains"]
    assert "domain:reimg2.org" in res["suggested_route_domains"]
    assert "domain:yastatic.net" not in res["suggested_route_domains"]


async def test_diag_store_helpers_and_quota(db):
    import time

    now = int(time.time())
    assert await db.diag_count_recent(777, now - 86400) == 0
    rid = await db.diag_create(777, "bob", "bob", "🌐 На всех", "https://remanga.org/", "403")
    assert rid > 0
    assert await db.diag_count_recent(777, now - 86400) == 1
    row = await db.diag_get(rid)
    assert row is not None and row["uid"] == 777 and row["notified_at"] is None
    assert await db.diag_mark_notified(rid) is True
    assert await db.diag_mark_notified(rid) is False


async def test_bot_fix_site_end_to_end_quota_busy_and_notify(db, tmp_path, monkeypatch):
    import time
    from types import SimpleNamespace
    from unittest.mock import AsyncMock

    from aiogram import Bot
    from aiogram.types import Update
    from sqlalchemy import text

    from vps_bot.bot import USER_DIAG_DAILY_LIMIT, reply_menu, router

    assert USER_DIAG_DAILY_LIMIT == 5
    user_kb = reply_menu(False)
    assert len(user_kb.keyboard) == 2
    assert any(btn.text == "🛠 Починить сайт" for row in user_kb.keyboard for btn in row)
    owner_kb = reply_menu(True)
    assert len(owner_kb.keyboard) == 3

    async with db.write() as c:
        await c.execute(
            text("INSERT INTO users(uid,username,email,identity) VALUES(777,'bob','bob','id-bob')")
        )

    monkeypatch.setattr("vps_bot.bot.resolve_public_ips", lambda _h: ["186.2.163.218"])

    diag_state = {"mode": "ok"}

    def mock_handler(request: httpx.Request) -> httpx.Response:
        if str(request.url).endswith("/check"):
            if diag_state["mode"] == "busy":
                return httpx.Response(429, json={"error": "busy"})
            return httpx.Response(
                200,
                json={
                    "target_url": "https://remanga.org/",
                    "host": "remanga.org",
                    "base_domain": "remanga.org",
                    "user_note": "403",
                    "exits": [
                        {"label": "FI direct", "ok": False, "status": 403, "elapsed_ms": 150, "block_signals": ["http_403"]},
                        {"label": "warp-masque", "ok": True, "status": 200, "elapsed_ms": 400, "block_signals": []},
                    ],
                    "network": {
                        "suggested_route_domains": ["domain:remanga.org", "domain:reimg.org"],
                        "failed": [],
                    },
                },
            )
        if "deepseek" in str(request.url):
            return httpx.Response(
                200,
                json={
                    "choices": [
                        {
                            "message": {
                                "content": json.dumps(
                                    {
                                        "summary_ru": "Финляндия 403, через warp работает.",
                                        "cause": "geo_block",
                                        "recommended_outbound": "warp-masque",
                                        "domains_to_route": ["domain:remanga.org", "domain:reimg.org"],
                                        "confidence": "high",
                                        "user_reply_ru": "Нашли проблему, скоро добавим в обход.",
                                    }
                                )
                            }
                        }
                    ]
                },
            )
        return httpx.Response(404)

    class FakePanel:
        async def inbounds(self):
            return {1: "🇩🇪 Германия", 5: "🇫🇮 Финляндия"}

        async def sally_data(self):
            return {"profiles": [], "profiles_by_email": {"bob": ["🇪🇺 Автовыбор LTE"]}}

        async def client(self, email):
            return {
                "client": {"email": email, "subId": "sub-bob", "tgId": 777, "enable": True},
                "inboundIds": [1, 5],
            }

    # Ensure identity matches account() check
    from vps_bot.access import digest

    async with db.write() as c:
        await c.execute(
            text("UPDATE users SET identity=:i WHERE uid=777"), {"i": digest("sub-bob")}
        )

    cfg = SimpleNamespace(
        owner_id=1,
        subscription_base="https://sub.example/s",
        diag_url="http://diag:8090",
        deepseek_api_key="sk-test",
        deepseek_model="deepseek-chat",
        monitor_targets=(),
        backup_targets=(),
        local_backup_dir=tmp_path,
        drive_folder_id="",
    )

    async with httpx.AsyncClient(transport=httpx.MockTransport(mock_handler)) as mock_client:
        dp = router(
            cfg,
            db,
            FakePanel(),
            monitor=SimpleNamespace(summary="ok"),
            reschedule=AsyncMock(),
            diag_client=mock_client,
        )
        bot = Bot("123456:ABCDEF")
        bot.session = AsyncMock()
        bot.session.side_effect = lambda _bot, _method, timeout=None: SimpleNamespace(
            message_id=500, text="ok"
        )

        # 1. User taps "🛠 Починить сайт" -> sees Auto-Select + inbounds + "🌐 На всех"
        await dp.feed_update(
            bot,
            Update.model_validate(
                {
                    "update_id": 601,
                    "message": {
                        "message_id": 1,
                        "chat": {"id": 777, "type": "private"},
                        "date": 3001,
                        "text": "🛠 Починить сайт",
                        "from": {"id": 777, "username": "bob", "first_name": "Bob", "is_bot": False},
                    },
                }
            ),
        )
        scope_msg = bot.session.await_args.args[1]
        btn_texts = [b.text for row in scope_msg.reply_markup.inline_keyboard for b in row]
        assert "🌐 На всех" in btn_texts
        assert "🇪🇺 Автовыбор LTE" in btn_texts
        assert "🇫🇮 Финляндия" in btn_texts

        # 2. User picks "🌐 На всех"
        await dp.feed_update(
            bot,
            Update.model_validate(
                {
                    "update_id": 602,
                    "callback_query": {
                        "id": "cb602",
                        "from": {"id": 777, "username": "bob", "first_name": "Bob", "is_bot": False},
                        "chat_instance": "c",
                        "data": "fix_scope:all",
                        "message": {"message_id": 500, "chat": {"id": 777, "type": "private"}, "date": 3002, "text": "x"},
                    },
                }
            ),
        )

        # 3. User sends URL + symptom -> diag + DeepSeek run -> owner gets report + notify button
        await dp.feed_update(
            bot,
            Update.model_validate(
                {
                    "update_id": 603,
                    "message": {
                        "message_id": 2,
                        "chat": {"id": 777, "type": "private"},
                        "date": 3003,
                        "text": "remanga.org 403",
                        "from": {"id": 777, "username": "bob", "first_name": "Bob", "is_bot": False},
                    },
                }
            ),
        )
        owner_calls = [
            call.args[1]
            for call in bot.session.await_args_list
            if getattr(call.args[1], "chat_id", None) == 1
            and "Диагностика #1" in getattr(call.args[1], "text", "")
        ]
        assert len(owner_calls) == 1
        assert "domain:reimg.org" in owner_calls[0].text
        notify_cb = next(
            b.callback_data
            for row in owner_calls[0].reply_markup.inline_keyboard
            for b in row
            if b.callback_data and b.callback_data.startswith("fix_notify:")
        )

        # 4. Owner taps "✅ Сообщить пользователю" -> user 777 gets confirmation
        await dp.feed_update(
            bot,
            Update.model_validate(
                {
                    "update_id": 604,
                    "callback_query": {
                        "id": "cb604",
                        "from": {"id": 1, "first_name": "Owner", "is_bot": False},
                        "chat_instance": "c",
                        "data": notify_cb,
                        "message": {"message_id": 501, "chat": {"id": 1, "type": "private"}, "date": 3004, "text": "x"},
                    },
                }
            ),
        )
        assert any(
            getattr(call.args[1], "chat_id", None) == 777
            and "remanga.org" in getattr(call.args[1], "text", "")
            and "настроен" in getattr(call.args[1], "text", "")
            for call in bot.session.await_args_list
        )

        # 5. Busy 429 from diag -> friendly message
        diag_state["mode"] = "busy"
        await dp.feed_update(
            bot,
            Update.model_validate(
                {
                    "update_id": 605,
                    "callback_query": {
                        "id": "cb605",
                        "from": {"id": 777, "username": "bob", "first_name": "Bob", "is_bot": False},
                        "chat_instance": "c",
                        "data": "fix_scope:all",
                        "message": {"message_id": 502, "chat": {"id": 777, "type": "private"}, "date": 3005, "text": "x"},
                    },
                }
            ),
        )
        await dp.feed_update(
            bot,
            Update.model_validate(
                {
                    "update_id": 606,
                    "message": {
                        "message_id": 3,
                        "chat": {"id": 777, "type": "private"},
                        "date": 3006,
                        "text": "remanga.org",
                        "from": {"id": 777, "username": "bob", "first_name": "Bob", "is_bot": False},
                    },
                }
            ),
        )
        assert "15 секунд" in bot.session.await_args.args[1].text

        # 6. Quota enforcement: fill up to 5 requests in last 24h -> 6th blocked
        for i in range(4):
            await db.diag_create(777, "bob", "bob", "all", f"https://s{i}.example/", "")
        assert await db.diag_count_recent(777, int(time.time()) - 86400) == 5
        await dp.feed_update(
            bot,
            Update.model_validate(
                {
                    "update_id": 607,
                    "message": {
                        "message_id": 4,
                        "chat": {"id": 777, "type": "private"},
                        "date": 3007,
                        "text": "🛠 Починить сайт",
                        "from": {"id": 777, "username": "bob", "first_name": "Bob", "is_bot": False},
                    },
                }
            ),
        )
        assert "5/5" in bot.session.await_args.args[1].text


async def test_bot_fix_site_notify_waits_for_commit_before_releasing_request(db, monkeypatch):
    import asyncio
    from types import SimpleNamespace
    from unittest.mock import AsyncMock

    from aiogram import Bot
    from aiogram.types import Update

    from vps_bot.bot import router

    req_id = await db.diag_create(777, "bob", None, "all", "https://example.org/", "")
    reached_commit = asyncio.Event()
    release_commit = asyncio.Event()
    mark_notified = db.diag_mark_notified

    async def delayed_commit(req_id):
        reached_commit.set()
        await release_commit.wait()
        return await mark_notified(req_id)

    monkeypatch.setattr(db, "diag_mark_notified", delayed_commit)
    bot = Bot("123456:example")
    bot.session = AsyncMock()
    dp = router(SimpleNamespace(owner_id=1), db, None, None, None)

    async def notify(update_id):
        await dp.feed_update(
            bot,
            Update.model_validate(
                {
                    "update_id": update_id,
                    "callback_query": {
                        "id": str(update_id),
                        "from": {"id": 1, "first_name": "Owner", "is_bot": False},
                        "chat_instance": "c",
                        "data": f"fix_notify:{req_id}",
                        "message": {
                            "message_id": 1,
                            "chat": {"id": 1, "type": "private"},
                            "date": 4001,
                            "text": "x",
                        },
                    },
                }
            ),
        )

    first = asyncio.create_task(notify(701))
    try:
        await asyncio.wait_for(reached_commit.wait(), 3)
        await notify(702)
    finally:
        release_commit.set()
        await first
    await notify(703)
    deliveries = [
        method
        for call in bot.session.await_args_list
        if (method := call.args[1]).__class__.__name__ == "SendMessage" and method.chat_id == 777
    ]
    assert len(deliveries) == 1
    assert (await db.diag_get(req_id))["status"] == "notified"


async def test_bot_fix_site_delivery_failures_do_not_lie_or_lock_retry(db, tmp_path, monkeypatch):
    from types import SimpleNamespace
    from unittest.mock import AsyncMock

    from aiogram import Bot
    from aiogram.types import Update
    from sqlalchemy import text

    from vps_bot.access import digest
    from vps_bot.bot import router

    async with db.write() as c:
        await c.execute(
            text("INSERT INTO users(uid,username,email,identity) VALUES(777,'bob','bob',:i)"),
            {"i": digest("sub-bob")},
        )
    monkeypatch.setattr("vps_bot.bot.resolve_public_ips", lambda _h: ["186.2.163.218"])

    def mock_handler(request: httpx.Request) -> httpx.Response:
        if str(request.url).endswith("/check"):
            return httpx.Response(
                200,
                json={
                    "target_url": "https://remanga.org/",
                    "host": "remanga.org",
                    "base_domain": "remanga.org",
                    "user_note": "403",
                    "exits": [{"label": "FI direct", "ok": False, "status": 403, "elapsed_ms": 120, "block_signals": []}],
                    "network": {"suggested_route_domains": ["domain:remanga.org"], "failed": []},
                },
            )
        return httpx.Response(404)

    class FakePanel:
        async def inbounds(self):
            return {5: "🇫🇮 Финляндия"}

        async def sally_data(self):
            return {"profiles": [], "profiles_by_email": {}}

        async def client(self, email):
            return {
                "client": {"email": email, "subId": "sub-bob", "tgId": 777, "enable": True},
                "inboundIds": [5],
            }

    cfg = SimpleNamespace(
        owner_id=1,
        subscription_base="https://sub.example/s",
        diag_url="http://diag:8090",
        deepseek_api_key="",
        deepseek_model="deepseek-chat",
        monitor_targets=(),
        backup_targets=(),
        local_backup_dir=tmp_path,
        drive_folder_id="",
    )

    fail_chat = {"target": 1}

    def fake_session(_bot, method, timeout=None):
        if getattr(method, "chat_id", None) == fail_chat["target"] and method.__class__.__name__ == "SendMessage":
            raise RuntimeError("telegram down")
        return SimpleNamespace(message_id=600, text="ok")

    async with httpx.AsyncClient(transport=httpx.MockTransport(mock_handler)) as mock_client:
        dp = router(
            cfg,
            db,
            FakePanel(),
            monitor=SimpleNamespace(summary="ok"),
            reschedule=AsyncMock(),
            diag_client=mock_client,
        )
        bot = Bot("123456:ABCDEF")
        bot.session = AsyncMock(side_effect=fake_session)

        # Case 1: Owner send_message fails -> user must NOT see success message
        await dp.feed_update(
            bot,
            Update.model_validate(
                {
                    "update_id": 701,
                    "callback_query": {
                        "id": "cb701",
                        "from": {"id": 777, "username": "bob", "first_name": "Bob", "is_bot": False},
                        "chat_instance": "c",
                        "data": "fix_scope:all",
                        "message": {"message_id": 600, "chat": {"id": 777, "type": "private"}, "date": 4001, "text": "x"},
                    },
                }
            ),
        )
        await dp.feed_update(
            bot,
            Update.model_validate(
                {
                    "update_id": 702,
                    "message": {
                        "message_id": 10,
                        "chat": {"id": 777, "type": "private"},
                        "date": 4002,
                        "text": "remanga.org 403",
                        "from": {"id": 777, "username": "bob", "first_name": "Bob", "is_bot": False},
                    },
                }
            ),
        )
        user_reply = bot.session.await_args.args[1].text
        assert "не удалось доставить отчёт" in user_reply
        assert "отправлена администратору" not in user_reply
        failed_row = await db.diag_get(1)
        assert failed_row is not None and failed_row["status"] == "failed"
        assert await db.diag_count_recent(777, 0) == 0

        # Case 2: Notify user fails -> request stays unnotified & retry succeeds
        req_id = await db.diag_create(777, "bob", "bob", "all", "https://remanga.org/", "403")
        fail_chat["target"] = 777
        await dp.feed_update(
            bot,
            Update.model_validate(
                {
                    "update_id": 703,
                    "callback_query": {
                        "id": "cb703",
                        "from": {"id": 1, "first_name": "Owner", "is_bot": False},
                        "chat_instance": "c",
                        "data": f"fix_notify:{req_id}",
                        "message": {"message_id": 601, "chat": {"id": 1, "type": "private"}, "date": 4003, "text": "x"},
                    },
                }
            ),
        )
        row_after_fail = await db.diag_get(req_id)
        assert row_after_fail is not None and row_after_fail["notified_at"] is None
        assert row_after_fail["status"] != "notified"
        fail_reply = bot.session.await_args.args[1]
        assert "Не удалось отправить" in fail_reply.text
        retry_cbs = [
            b.callback_data
            for row in fail_reply.reply_markup.inline_keyboard
            for b in row
            if b.callback_data
        ]
        assert f"fix_notify:{req_id}" in retry_cbs

        # Retry after Telegram recovers -> delivers and marks notified
        fail_chat["target"] = None
        await dp.feed_update(
            bot,
            Update.model_validate(
                {
                    "update_id": 704,
                    "callback_query": {
                        "id": "cb704",
                        "from": {"id": 1, "first_name": "Owner", "is_bot": False},
                        "chat_instance": "c",
                        "data": f"fix_notify:{req_id}",
                        "message": {"message_id": 602, "chat": {"id": 1, "type": "private"}, "date": 4004, "text": "x"},
                    },
                }
            ),
        )
        row_after_ok = await db.diag_get(req_id)
        assert row_after_ok is not None and row_after_ok["notified_at"] is not None
        assert row_after_ok["status"] == "notified"
        assert "уведомлён" in bot.session.await_args.args[1].text


