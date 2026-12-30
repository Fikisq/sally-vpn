"""Owner-only subscription operations. Never put subscription URLs in callback data."""

import asyncio
import secrets
import time
from collections import OrderedDict
from datetime import datetime
from zoneinfo import ZoneInfo

from aiogram.exceptions import TelegramAPIError
from aiogram.types import LinkPreviewOptions
from sqlalchemy import text

from .access import digest, identity, origin, reconcile_subscription_rotation, safe_tg_id
from .db import audit
from .panel import PanelError


class Conflict(Exception):
    """The owner must review the binding again."""


class ConfirmStore:
    """Bounded TTL store for single-use confirmation tickets."""

    def __init__(self, *, max_size: int = 512, default_ttl: float = 180.0) -> None:
        self._items: OrderedDict[object, tuple[str, float, object]] = OrderedDict()
        self._max_size = max_size
        self._default_ttl = default_ttl

    def _prune(self, now: float) -> None:
        expired = [k for k, (_, exp, _) in self._items.items() if exp < now]
        for k in expired:
            self._items.pop(k, None)

    def issue(self, scope: object, payload: object = None, *, ttl: float | None = None) -> str:
        now = time.monotonic()
        self._prune(now)
        token = secrets.token_urlsafe(12)
        self._items[scope] = (token, now + (self._default_ttl if ttl is None else ttl), payload)
        self._items.move_to_end(scope)
        while len(self._items) > self._max_size:
            self._items.popitem(last=False)
        return token

    def consume(self, scope: object, token: str) -> tuple[bool, object]:
        entry = self._items.pop(scope, None)
        if not entry or entry[0] != token or entry[1] < time.monotonic():
            return False, None
        return True, entry[2]

    def clear(self, scope: object) -> None:
        self._items.pop(scope, None)


def reference(row):
    version = digest(f"{row['email']}:{row['identity']}:{row['activation']}")[:16]
    return f"{row['uid']}:{version}"


async def binding(db, ref):
    uid = int(ref.split(":")[0])
    rows = await db.rows(
        """SELECT users.*, invites.hash AS activation FROM users
        LEFT JOIN invites ON users.uid=invites.uid AND invites.state='done' WHERE users.uid=:uid""",
        uid=uid,
    )
    if not rows or (":" in ref and reference(rows[0]) != ref):
        raise Conflict()
    return rows[0]


async def checked_client(panel, row, email=None, *, db=None):
    rec = await panel.client(email or row["email"])
    client = rec["client"]
    if safe_tg_id(client.get("tgId")) not in (0, row["uid"]):
        raise Conflict()
    if (
        not email
        and identity(client) != row["identity"]
        and (db is None or not await reconcile_subscription_rotation(db, row, client))
    ):
        raise Conflict()
    return rec


async def save_binding(db, row, action, client=None):
    async with db.write() as conn:
        args = {"uid": row["uid"], "old": row["identity"], "email": row["email"]}
        where = " WHERE uid=:uid AND identity=:old AND email=:email"
        if action == "unlink":
            result = await conn.execute(text("DELETE FROM users" + where), args)
            await conn.execute(text("DELETE FROM invites WHERE uid=:uid"), args)
        else:
            args.update(
                new=identity(client),
                target=client["email"],
                marker=row["bot_origin"] if origin(client) == row["bot_origin"] else None,
            )
            if await conn.scalar(
                text("SELECT 1 FROM users WHERE uid!=:uid AND (email=:target OR identity=:new)"),
                args,
            ):
                raise Conflict()
            result = await conn.execute(
                text("UPDATE users SET email=:target,identity=:new,bot_origin=:marker" + where),
                args,
            )
        if result.rowcount != 1:
            raise Conflict()
        if action != "unlink" and (
            client["email"] != row["email"] or identity(client) != row["identity"]
        ):
            await conn.execute(
                text("DELETE FROM subscription_rotations WHERE uid=:uid"), {"uid": row["uid"]}
            )
        await audit(conn, f"user.{action} {row['uid']}")


def needs_cleanup(row, target_email):
    return bool(row["bot_origin"]) and row["email"].casefold() != target_email.casefold()


async def remove_generated(db, panel, row, target):
    """Do not retry ambiguous deletes. Keep a working new binding on failure."""
    old = row["email"]
    uid = row["uid"]
    try:
        # Confirm both records again after the local transaction has committed.
        current = await binding(db, str(uid))
        replacement = (await checked_client(panel, current))["client"]
        if (
            current["email"] != target["email"]
            or identity(replacement) != identity(target)
            or replacement.get("enable") is not True
            or identity(target) == row["identity"]
        ):
            raise Conflict()
        old_client = (await checked_client(panel, row))["client"]
        if (
            not needs_cleanup(row, current["email"])
            or origin(old_client) != row["bot_origin"]
            or safe_tg_id(old_client.get("tgId")) != uid
        ):
            raise Conflict()
        if await db.rows(
            """SELECT 1 FROM users WHERE email=:e OR identity=:i
          UNION ALL SELECT 1 FROM invites WHERE state='pending' AND email=:e COLLATE NOCASE""",
            e=old,
            i=row["identity"],
        ):
            raise Conflict()
        result = await panel.call("clients/del", "POST", params={"email": old})
        if result and (
            result.get("nodePending")
            or any(n.get("status") != "applied" for n in result.get("nodeResults") or [])
        ):
            raise PanelError("partial")
    except (Conflict, PanelError, ValueError, TypeError, KeyError):
        status = "review"
    else:
        status = "deleted"
    async with db.write() as c:
        await audit(c, f"cleanup.{status} {uid} {old}")
    return status == "deleted"


def sum_traffic(usage):
    if not usage:
        return 0.0, 0.0
    records = usage if isinstance(usage, list) else [usage]
    up = sum((i.get("up") or 0) for i in records if isinstance(i, dict)) / 2**30
    down = sum((i.get("down") or 0) for i in records if isinstance(i, dict)) / 2**30
    return up, down


def format_client_quota(client: dict, usage, zone: str) -> tuple[float, float, str, str, str]:
    """Return (up_gib, down_gib, limit_text, expiry_short, expiry_full)."""
    up, down = sum_traffic(usage)
    total_gib = (client.get("totalGB") or 0) / 2**30
    limit_text = f"{total_gib:g}" if total_gib else "∞"
    exp = client.get("expiryTime") or 0
    if exp > 0:
        dt = datetime.fromtimestamp(exp / 1000, ZoneInfo(zone))
        expiry_short = dt.strftime("%d.%m.%Y")
        expiry_full = dt.strftime("%d.%m.%Y %H:%M")
    elif exp < 0:
        expiry_short = f"{-exp / 86400000:g} d"
        expiry_full = expiry_short
    else:
        expiry_short = "∞"
        expiry_full = "∞"
    return up, down, limit_text, expiry_short, expiry_full


async def rotation_sub_id(db, row, client):
    """Reserve a subId before sending it. A retry reuses the saved value."""
    uid, email, old = row["uid"], row["email"], row["identity"]
    panel_origin = origin(client)
    async with db.write() as c:
        current = await c.scalar(
            text("SELECT identity FROM users WHERE uid=:uid AND email=:email"),
            {"uid": uid, "email": email},
        )
        if current != old:
            raise Conflict()
        pending = (
            await c.execute(text("SELECT * FROM subscription_rotations WHERE uid=:uid"), {"uid": uid})
        ).mappings().first()
        if pending:
            if (pending["email"], pending["old_identity"], pending["panel_origin"]) != (
                email, old, panel_origin
            ):
                raise Conflict()
            return pending["new_sub_id"]
        new_sub = secrets.token_hex(16)
        await c.execute(
            text(
                "INSERT INTO subscription_rotations (uid,email,old_identity,new_sub_id,panel_origin) "
                "VALUES (:uid,:email,:old,:new,:origin)"
            ),
            {"uid": uid, "email": email, "old": old, "new": new_sub, "origin": panel_origin},
        )
        return new_sub


async def rotate_client_sub_id(db, panel, row, *, self_service=False) -> tuple[dict, bool, bool]:
    """Return the client, whether the change is confirmed, and whether sync is uncertain."""
    lock = db.subscription_lock(row["uid"])
    if lock.locked():
        raise Conflict()
    async with lock:
        email = row["email"]
        current = await binding(db, str(row["uid"]))
        if (email, row["identity"]) != (current["email"], current["identity"]):
            raise Conflict()
        before = (await checked_client(panel, row, email))["client"]
        if self_service and before.get("enable") is False:
            raise Conflict()
        if identity(before) != row["identity"]:
            if await reconcile_subscription_rotation(db, row, before):
                return before, True, True
            raise Conflict()
        new_sub = await rotation_sub_id(db, row, before)
        uncertain = False
        try:
            result = await panel.call(
                "clients/sally-rotate-sub-id",
                "POST",
                json={"email": email, "subId": new_sub, "expectedIdentity": row["identity"]},
            )
            if result:
                uncertain = bool(
                    result.get("nodePending")
                    or any(n.get("status") != "applied" for n in result.get("nodeResults") or [])
                )
        except PanelError:
            uncertain = True
        try:
            after = (await checked_client(panel, row, email))["client"]
        except PanelError:
            return before, False, True
        confirmed = after["subId"] == new_sub and await reconcile_subscription_rotation(
            db, row, after
        )
        return after, confirmed, uncertain or not confirmed


async def statistics(panel, row, zone, *, db=None):
    rec = await checked_client(panel, row, db=db)
    client = rec["client"]
    usage = await panel.traffic(row["email"])
    up, down, _, _, date = format_client_quota(client, usage, zone)
    names = await panel.inbounds()
    servers = "\n".join(names.get(i, str(i)) for i in rec.get("inboundIds") or [])
    limit = (client.get("totalGB") or 0) / 2**30
    limit_text = f"{limit:.1f}" if limit else "∞"
    return (
        f"{row['email']}\n"
        f"↑ {up:.2f} GiB   ↓ {down:.2f} GiB\n"
        f"Σ {up + down:.2f} / {limit_text} GiB\n"
        f"📅 {date}\n"
        f"{servers}"
    )


class Cards:
    def __init__(self, db, panel, owner_id):
        self.db = db
        self.panel = panel
        self.owner_id = owner_id
        self.lock = asyncio.Lock()
        self.confirmation = None

    async def handle(self, actor, action, show, t, link, bot, pending, zone, entered=None):
        if actor != self.owner_id:
            raise Conflict()
        async with self.lock:
            try:
                await self.render(action, show, t, link, bot, pending, zone, entered)
            except Conflict:
                await show(
                    t(
                        "Карточка устарела или привязка конфликтует. Проверьте клиента и Telegram ID.",
                        "Stale card or binding conflict. Check the client and Telegram ID.",
                    ),
                    [("←", "users")],
                )
            except TelegramAPIError:
                await show(
                    t("Telegram не подтвердил доставку.", "Telegram did not confirm delivery.")
                )

    async def render(self, action, show, t, link, bot, pending, zone, entered):
        op, _, arg = action.partition(":")
        if op == "users":
            page_size = 20
            offset = max(0, int(arg or 0))
            bound_rows = await self.db.rows("SELECT uid,username,email FROM users ORDER BY uid")
            panel_clients = []
            if hasattr(self.panel, "clients_summary"):
                try:
                    raw_clients = await self.panel.clients_summary()
                    if isinstance(raw_clients, list):
                        panel_clients = raw_clients
                except PanelError:
                    panel_clients = []
            panel_map = {c["email"].casefold(): c for c in panel_clients}
            bound_emails = {r["email"].casefold() for r in bound_rows}

            online_emails: set[str] | None = None
            if hasattr(self.panel, "online_clients"):
                try:
                    raw_online = await self.panel.online_clients()
                    if isinstance(raw_online, set):
                        online_emails = raw_online
                except PanelError:
                    online_emails = None

            def status_icon(email_val: str, enabled_val: bool, *, bound: bool) -> str:
                if not enabled_val:
                    return "⛔ "
                if online_emails is None:
                    return "✅ " if bound else ""
                return "🟢 " if email_val.casefold() in online_emails else "⚪ "

            def is_online(email_val: str) -> bool:
                return online_emails is not None and email_val.casefold() in online_emails

            bound_sorted = sorted(
                bound_rows,
                key=lambda r: (not is_online(r["email"]), r["email"].casefold()),
            )
            entries = []
            for r in bound_sorted:
                pc = panel_map.get(r["email"].casefold())
                enabled_val = pc is None or pc.get("enable", True)
                prefix = status_icon(r["email"], enabled_val, bound=True)
                entries.append((f"{prefix}{r['email']} · @{r['username']}", f"card:{r['uid']}"))

            unbound_clients = [c for c in panel_clients if c["email"].casefold() not in bound_emails]
            unbound_sorted = sorted(
                unbound_clients,
                key=lambda c: (
                    not is_online(c["email"]),
                    not c.get("enable", True),
                    c["email"].casefold(),
                ),
            )
            for c in unbound_sorted:
                email = c["email"]
                enabled_val = c.get("enable", True)
                prefix = status_icon(email, enabled_val, bound=False)
                cb = f"bind_pick:{email}"
                if len(cb.encode()) > 64:
                    cb = "bind"
                entries.append((f"{prefix}{email}", cb))

            page = entries[offset : offset + page_size]
            nav = []
            if offset:
                nav.append(("← " + t("Назад", "Prev"), f"users:{max(0, offset - page_size)}"))
            if offset + page_size < len(entries):
                nav.append((t("Далее", "Next") + " →", f"users:{offset + page_size}"))

            pending_req_rows = await self.db.rows(
                "SELECT COUNT(*) AS n FROM join_requests WHERE state='pending'"
            )
            pending_reqs = pending_req_rows[0]["n"] if pending_req_rows else 0

            unbound_count = max(0, len(entries) - len(bound_rows))
            header = f"🛡 Sally VPN • {t('Клиенты', 'Clients')} ({len(entries)})\n"
            parts = []
            if online_emails is not None:
                all_emails = {r["email"].casefold() for r in bound_rows} | set(panel_map)
                online_count = len(online_emails & all_emails) if all_emails else len(online_emails)
                parts.append(t(f"🟢 В сети: {online_count}", f"🟢 Online: {online_count}"))
            parts.append(t(f"Привязано: {len(bound_rows)}", f"Bound: {len(bound_rows)}"))
            parts.append(t(f"Без TG: {unbound_count}", f"Unbound: {unbound_count}"))
            if pending_reqs:
                parts.append(t(f"Заявок: {pending_reqs}", f"Requests: {pending_reqs}"))
            header += " · ".join(parts)
            if not entries:
                header += "\n" + t("Список пуст.", "No clients yet.")
            controls = []
            if pending_reqs:
                controls.append(
                    (t(f"📥 Заявки ({pending_reqs})", f"📥 Requests ({pending_reqs})"), "reqs:0")
                )
            controls.extend(
                [
                    (t("➕ Пригласить", "➕ Invite"), "new"),
                    (t("🔄 Обновить", "🔄 Refresh"), f"users:{offset}"),
                    (t("✖️ Закрыть", "✖️ Close"), "close_qr"),
                ]
            )
            return await show(header, page + nav + controls, columns=2)
        if op == "confirm":
            ticket, self.confirmation = self.confirmation, None
            if not ticket or ticket[0] != arg or ticket[1] < time.monotonic():
                raise Conflict()
            _, _, op, arg, entered, expected = ticket
            return await self.apply(op, arg, entered, expected, show, t, link, bot)
        self.confirmation = None
        if op == "sp_t":
            raw_pid, _, ref_arg = arg.partition(":")
            pid = int(raw_pid)
            row = await binding(self.db, ref_arg)
            await checked_client(self.panel, row, db=self.db)
            sdata = await self.panel.sally_data()
            cur_ids = sdata.get("profile_ids_by_email", {}).get(row["email"].casefold(), set())
            if pid in cur_ids:
                await self.panel.assign_sally(row["email"], remove=[pid])
            else:
                await self.panel.assign_sally(row["email"], add=[pid])
            async with self.db.write() as c:
                await audit(c, f"user.sally_profile {row['uid']} {pid}")
            op, arg = "sally_prof", str(row["uid"])
        row = await binding(self.db, arg)
        ref = reference(row)
        back = [("←", f"card:{row['uid']}")]
        title = f"👤 @{row['username']} · ID {row['uid']}\n3x-ui • {row['email']}"
        if op == "sally_prof":
            rec = await checked_client(self.panel, row, db=self.db)
            ref = reference({**row, "identity": identity(rec["client"])})
            sdata = await self.panel.sally_data()
            profiles = sdata.get("profiles") or []
            cur_ids = sdata.get("profile_ids_by_email", {}).get(row["email"].casefold(), set())
            prof_items = []
            for p in profiles:
                mark = "✅ " if p["id"] in cur_ids else "▫️ "
                suffix = "" if p.get("enabled", True) else t(" (выкл)", " (off)")
                prof_items.append((mark + p["remark"] + suffix, f"sp_t:{p['id']}:{ref}"))
            body = title + "\n\n" + (
                t("Выберите профили автовыбора:", "Select auto-select profiles:")
                if profiles
                else t(
                    "В 3x-ui пока нет профилей автовыбора.",
                    "No auto-select profiles in 3x-ui yet.",
                )
            )
            return await show(body, prof_items + back)
        if op == "toggle_json":
            rec = await checked_client(self.panel, row, db=self.db)
            row = {**row, "identity": identity(rec["client"])}
            sdata = await self.panel.sally_data()
            cur_json = sdata["auto_json_by_email"].get(row["email"].casefold(), False)
            new_json = not cur_json
            await self.panel.set_sally_auto_json(row["email"], new_json)
            async with self.db.write() as c:
                await audit(c, f"user.auto_json {row['uid']} {int(new_json)}")
            op = "card"
        if op == "card":
            items = []
            try:
                rec = await checked_client(self.panel, row, db=self.db)
                client = rec["client"]
                ref = reference({**row, "identity": identity(client)})
                enabled = client.get("enable") is True
                online_state: bool | None = None
                if hasattr(self.panel, "online_clients"):
                    try:
                        raw_online = await self.panel.online_clients()
                        if isinstance(raw_online, set):
                            online_state = row["email"].casefold() in raw_online
                    except PanelError:
                        online_state = None
                if not enabled:
                    status = t("🔴 Отключён", "🔴 Disabled")
                elif online_state is True:
                    status = t("🟢 В сети", "🟢 Online")
                elif online_state is False:
                    status = t("⚪ Не в сети", "⚪ Offline")
                else:
                    status = t("🟢 Включён", "🟢 Enabled")

                auto_json_state: bool | None = None
                assigned_profiles: list[str] = []
                has_sally_profiles = False
                if hasattr(self.panel, "sally_data"):
                    try:
                        sdata = await self.panel.sally_data()
                        if isinstance(sdata, dict) and "auto_json_by_email" in sdata:
                            ekey = row["email"].casefold()
                            auto_json_state = bool(sdata["auto_json_by_email"].get(ekey, False))
                            assigned_profiles = sdata.get("profiles_by_email", {}).get(ekey, [])
                            has_sally_profiles = bool(sdata.get("profiles"))
                    except PanelError:
                        auto_json_state = None

                title += f"\n{status} · {t('Инбаундов', 'Inbounds')}: {len(rec.get('inboundIds') or [])}"
                if auto_json_state is not None:
                    fmt_line = (
                        t("⚡ Авто-JSON: Включён", "⚡ Auto-JSON: ON")
                        if auto_json_state
                        else t("📄 Авто-JSON: Выключен", "📄 Auto-JSON: OFF")
                    )
                    if assigned_profiles:
                        fmt_line += " · " + ", ".join(assigned_profiles)
                    title += f"\n{fmt_line}"

                items = [
                    (t("📊 Статистика", "📊 Usage"), "stats:" + ref),
                    (t("🔄 Новая ссылка", "🔄 Rotate link"), "rotate:" + ref),
                ]
                if has_sally_profiles:
                    items.append((t("🎯 Автовыбор", "🎯 Auto-Select"), "sally_prof:" + ref))
                if auto_json_state is not None:
                    items.append(
                        (
                            t("⚡ Авто-JSON: ВКЛ", "⚡ Auto-JSON: ON")
                            if auto_json_state
                            else t("⚡ Авто-JSON: ВЫКЛ", "⚡ Auto-JSON: OFF"),
                            "toggle_json:" + ref,
                        )
                    )
                if enabled:
                    items.extend(
                        [
                            (t("📨 Отправить ссылку", "📨 Send link"), "send:" + ref),
                            (t("⛔ Заблокировать", "⛔ Disable"), "block:" + ref),
                        ]
                    )
                elif client.get("enable") is False:
                    items.append((t("✅ Разблокировать", "✅ Enable"), "unblock:" + ref))
            except (Conflict, PanelError):
                title += t(
                    "\n⚠️ Проверьте запись и привязку в 3x-ui.", "\n⚠️ Check the binding in 3x-ui."
                )
            return await show(
                title,
                [
                    *items,
                    (t("🔗 Перепривязать", "🔗 Rebind"), "rebind:" + ref),
                    (t("🗑 Отвязать TG", "🗑 Unlink"), "unlink:" + ref),
                    ("← " + t("Клиенты", "Clients"), "users"),
                ],
                columns=2,
            )
        if op == "stats":
            return await show(await statistics(self.panel, row, zone, db=self.db), back)
        if op == "rebind" and entered is None:
            pending[self.owner_id] = action
            return await show(
                title + t("\nВведите email клиента из 3x-ui.", "\nEnter the 3x-ui client email."),
                back,
            )
        expected = None
        if op != "unlink":
            if op == "rebind":
                entered = (entered or "").strip()
                if not entered:
                    raise Conflict()
            client = (await checked_client(self.panel, row, entered, db=self.db))["client"]
            if entered is None:
                ref = reference({**row, "identity": identity(client)})
            expected = identity(client)
            if op == "rebind":
                if await self.db.rows(
                    "SELECT 1 FROM users WHERE uid!=:uid AND (email=:e OR identity=:i)",
                    uid=row["uid"],
                    e=entered,
                    i=expected,
                ):
                    raise Conflict()
                title += f" → {entered}"
        hints = {
            "rebind": t(
                "Заменить привязку? Старая подписка продолжит работать.",
                "Rebind? The previous subscription remains valid.",
            ),
            "rotate": t(
                "Сменить subId? Старая ссылка перестанет обновляться. Импортированные подключения сохранятся. Новую ссылку отправьте отдельно.",
                "Rotate subId? Imported connections remain. Send the new URL separately.",
            ),
            "send": t("Отправить ссылку этому Telegram ID?", "Send the link to this Telegram ID?"),
            "block": t(
                "Отключить клиента на всех его инбаундах?", "Disable on all attached inbounds?"
            ),
            "unblock": t("Включить клиента в 3x-ui?", "Enable this client in 3x-ui?"),
            "unlink": t(
                "Удалить связь в боте? Подписка и поля панели сохранятся.",
                "Unlink in the bot? Panel settings and subscription remain intact.",
            ),
        }
        if op == "rebind" and needs_cleanup(row, entered):
            hints[op] = t(
                f"После успешной привязки удалить созданного ботом клиента {row['email']} со всех инбаундов вместе со статистикой? Это необратимо.",
                f"After rebinding, delete bot-created client {row['email']} from all inbounds including its traffic history? This cannot be undone.",
            )
        key = secrets.token_urlsafe(12)
        self.confirmation = (key, time.monotonic() + 180, op, ref, entered, expected)
        return await show(
            title + "\n\n" + hints[op], [(t("Подтвердить", "Confirm"), "confirm:" + key), *back]
        )

    async def apply(self, op, ref, email, expected, show, t, link, bot):
        row = await binding(self.db, ref)
        uid = row["uid"]
        back = [("←", f"card:{uid}")]
        if op == "unlink":
            await save_binding(self.db, row, op)
            return await show(t("Telegram отвязан.", "Telegram unlinked."), [("←", "users")])
        if op == "rotate":
            if expected != row["identity"]:
                raise Conflict()
            _, confirmed, uncertain = await rotate_client_sub_id(self.db, self.panel, row)
            if not confirmed or uncertain:
                return await show(
                    t(
                        "⚠️ Не все изменения подтверждены. Проверьте мастер и ноды перед повтором.",
                        "⚠️ Check master and nodes before retrying.",
                    ),
                    back,
                )
            return await show(t("Готово.", "Done."), back)
        client = (await checked_client(self.panel, row, email))["client"]
        if identity(client) != expected:
            raise Conflict()
        if op == "send":
            if client.get("enable") is not True:
                raise Conflict()
            await bot.send_message(
                uid,
                link(client),
                protect_content=True,
                link_preview_options=LinkPreviewOptions(is_disabled=True),
            )
        elif op == "rebind":
            cleanup = needs_cleanup(row, email)
            if cleanup and (
                client.get("enable") is not True or identity(client) == row["identity"]
            ):
                raise Conflict()
            await save_binding(self.db, row, op, client)
            if cleanup:
                if await remove_generated(self.db, self.panel, row, client):
                    return await show(
                        t(
                            "Привязка изменена. Панель подтвердила удаление старого клиента.",
                            "Rebound. Panel confirmed deletion.",
                        ),
                        back,
                    )
                return await show(
                    t(
                        f"⚠️ Привязка изменена. Удаление {row['email']} не подтверждено. Проверьте клиента и ноды в 3x-ui.",
                        f"⚠️ Rebound. Deletion of {row['email']} unconfirmed. Check 3x-ui and nodes.",
                    ),
                    back,
                )
        else:
            if op not in ("block", "unblock"):
                raise Conflict()
            patch = {"enable": op == "unblock"}
            if client.get("enable") is not (op == "block"):
                raise Conflict()
            uncertain = False
            try:
                result = await self.panel.call(
                    "clients/update", "POST", params={"email": row["email"]}, json=patch
                )
                if result:
                    uncertain = result.get("nodePending") or any(
                        n.get("status") != "applied" for n in result.get("nodeResults") or []
                    )
            except PanelError:
                uncertain = True
            after = (await checked_client(self.panel, row, row["email"]))["client"]
            if any(after.get(k) != v for k, v in patch.items()) or identity(after) != expected:
                uncertain = True
            if uncertain:
                return await show(
                    t(
                        "⚠️ Не все изменения подтверждены. Проверьте мастер и ноды перед повтором.",
                        "⚠️ Check master and nodes before retrying.",
                    ),
                    back,
                )
        if op not in ("rotate", "rebind"):
            async with self.db.write() as c:
                await audit(c, f"user.{op} {uid}")
        return await show(t("Готово.", "Done."), back)
