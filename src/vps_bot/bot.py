import asyncio
import logging
import time
from collections import OrderedDict
from datetime import datetime
from io import BytesIO
from urllib.parse import quote, urlsplit
from zoneinfo import ZoneInfo

import httpx
import qrcode
from aiogram import BaseMiddleware, Dispatcher, F
from aiogram.exceptions import TelegramBadRequest
from aiogram.types import (
    BufferedInputFile,
    CallbackQuery,
    CopyTextButton,
    InlineKeyboardButton,
    InlineKeyboardMarkup,
    KeyboardButton,
    LinkPreviewOptions,
    Message,
    ReplyKeyboardMarkup,
    Update,
)
from sqlalchemy import text

from .access import Denied, RequestHandled, account, approve_invite, deny_join_request, identity
from .db import audit
from .management import (
    Cards,
    ConfirmStore,
    Conflict,
    binding,
    format_client_quota,
    reference,
    rotate_client_sub_id,
)
from .panel import PanelError
from .site_diag import (
    InvalidTargetError,
    call_deepseek_triage,
    extract_url_and_note,
    format_owner_diag_message,
    resolve_public_ips,
)

BRAND = "🛡 Sally VPN"
USER_DIAG_DAILY_LIMIT = 5
log = logging.getLogger(__name__)

MENU_TEXT_MAP = {
    # Compact 3x3 / 2x2 layout labels
    "👤 Подписка": "sub",
    "🌐 Сайт": "site",
    "🛠 Починить сайт": "fix",
    "📖 Помощь": "help",
    "👥 Клиенты": "users",
    "➕ Инвайт": "new",
    "📡 Статус": "monitor",
    "📦 Бэкапы": "backups",
    "🔌 Инбаунды": "inbounds",
    "📢 Рассылка": "broadcast",
    # Backward-compatible legacy labels
    "👤 Моя подписка": "sub",
    "📖 Инструкции": "help",
    "👥 Пользователи": "users",
    "➕ Пригласить": "new",
    "📡 Мониторинг": "monitor",
    "🏠 Главное меню": "home",
}


def reply_menu(owner: bool) -> ReplyKeyboardMarkup:
    if owner:
        rows = [
            [
                KeyboardButton(text="👤 Подписка"),
                KeyboardButton(text="🌐 Сайт"),
                KeyboardButton(text="📖 Помощь"),
            ],
            [
                KeyboardButton(text="👥 Клиенты"),
                KeyboardButton(text="➕ Инвайт"),
                KeyboardButton(text="📡 Статус"),
            ],
            [
                KeyboardButton(text="📦 Бэкапы"),
                KeyboardButton(text="🔌 Инбаунды"),
                KeyboardButton(text="📢 Рассылка"),
            ],
        ]
    else:
        rows = [
            [
                KeyboardButton(text="👤 Подписка"),
                KeyboardButton(text="🌐 Сайт"),
            ],
            [
                KeyboardButton(text="🛠 Починить сайт"),
                KeyboardButton(text="📖 Помощь"),
            ],
        ]
    return ReplyKeyboardMarkup(keyboard=rows, resize_keyboard=True, is_persistent=True)


def make_qr_png(url: str) -> bytes:
    qr = qrcode.QRCode(box_size=6, border=2)
    qr.add_data(url)
    qr.make(fit=True)
    buf = BytesIO()
    qr.make_image(fill_color="black", back_color="white").save(buf, format="PNG")
    return buf.getvalue()


def buttons(items, columns=1):
    rows = []
    if columns <= 1:
        for name, action in items:
            rows.append([_make_button(name, action)])
    else:
        buf = []
        for name, action in items:
            buf.append(_make_button(name, action))
            if len(buf) == columns:
                rows.append(buf)
                buf = []
        if buf:
            rows.append(buf)
    return InlineKeyboardMarkup(inline_keyboard=rows)


def _make_button(name, action):
    return InlineKeyboardButton(
        text=name,
        **({"url": action} if action.startswith("https://") else {"callback_data": action}),
    )


def _extract_broadcast_payload(msg: Message) -> dict | None:
    """Extract text or single-media (photo/video/animation/document) payload from a message."""
    caption = (msg.caption or "").strip()
    if msg.photo:
        return {"kind": "photo", "file_id": msg.photo[-1].file_id, "text": caption}
    if msg.video:
        return {"kind": "video", "file_id": msg.video.file_id, "text": caption}
    if msg.animation:
        return {"kind": "animation", "file_id": msg.animation.file_id, "text": caption}
    if msg.document:
        return {"kind": "document", "file_id": msg.document.file_id, "text": caption}
    text_val = (msg.text or "").strip()
    if text_val:
        return {"kind": "text", "file_id": None, "text": text_val}
    return None


async def _send_broadcast_item(bot, chat_id: int, payload: dict, *, prefix: str, reply_markup=None):
    kind = payload.get("kind", "text")
    file_id = payload.get("file_id")
    body = (payload.get("text") or "").strip()
    full_text = f"{prefix}\n\n{body}" if body else prefix
    if kind == "photo" and file_id:
        return await bot.send_photo(
            chat_id,
            file_id,
            caption=full_text[:1024],
            reply_markup=reply_markup,
        )
    if kind == "video" and file_id:
        return await bot.send_video(
            chat_id,
            file_id,
            caption=full_text[:1024],
            reply_markup=reply_markup,
        )
    if kind == "animation" and file_id:
        return await bot.send_animation(
            chat_id,
            file_id,
            caption=full_text[:1024],
            reply_markup=reply_markup,
        )
    if kind == "document" and file_id:
        return await bot.send_document(
            chat_id,
            file_id,
            caption=full_text[:1024],
            reply_markup=reply_markup,
        )
    return await bot.send_message(
        chat_id,
        full_text[:4096],
        reply_markup=reply_markup,
        link_preview_options=LinkPreviewOptions(is_disabled=True),
    )


class UpdateDeduplicator(BaseMiddleware):
    """Ignore retried Telegram updates with an already-processed update_id."""

    def __init__(self, max_size=512):
        self.seen: OrderedDict[int, None] = OrderedDict()
        self.max_size = max_size

    async def __call__(self, handler, event, data):
        if isinstance(event, Update):
            uid = event.update_id
            if uid in self.seen:
                return None
            self.seen[uid] = None
            if len(self.seen) > self.max_size:
                self.seen.popitem(last=False)
        return await handler(event, data)


def _lru_put(store: OrderedDict, key, value, *, max_size: int = 512) -> None:
    store[key] = value
    store.move_to_end(key)
    while len(store) > max_size:
        store.popitem(last=False)


async def _bot_share_link(bot) -> tuple[str, str]:
    """Return (bot_link, tg_share_url) or ('', '') if bot username is unavailable."""
    try:
        me = await bot.get_me()
        if getattr(me, "username", None):
            bot_link = f"https://t.me/{me.username}"
            share_url = (
                "https://t.me/share/url?url="
                + quote(bot_link, safe="")
                + "&text="
                + quote("Открой бота Sally VPN и нажми Start", safe="")
            )
            return bot_link, share_url
    except Exception as exc:  # noqa: BLE001
        log.debug("get_me failed: %s", type(exc).__name__)
    return "", ""


FIELDS = {
    "gb": "Квота (ГиБ / GiB)",
    "ips": "Лимит IP",
    "days": "Срок (дней / days)",
    "support": "Поддержка (username)",
    "poll_seconds": "Мониторинг (сек / sec)",
    "backup_time": "Бэкап (sun 04:00)",
    "timezone": "Часовой пояс (IANA)",
    "attempts": "Попытки бэкапа",
    "reminder_day": "Напоминание (день 1–28)",
    "cpu": "Порог CPU %",
    "ram": "Порог RAM %",
    "disk": "Порог Disk %",
    "language": "Язык (ru / en)",
}


def router(
    cfg,
    db,
    panel,
    monitor,
    reschedule,
    backups=None,
    dedup=False,
    diag_client: httpx.AsyncClient | None = None,
):
    dp = Dispatcher()
    if dedup:
        dp.update.outer_middleware(UpdateDeduplicator())
    pending: OrderedDict[int, str] = OrderedDict()
    fix_scopes: OrderedDict[int, dict[str, str]] = OrderedDict()
    notifying_diag: set[int] = set()
    notifying_join: set[int] = set()
    last_screen: OrderedDict[int, int] = OrderedDict()
    last_anchor: OrderedDict[int, int] = OrderedDict()
    qr_cache: OrderedDict[str, str] = OrderedDict()
    confirmations = ConfirmStore(max_size=512, default_ttl=180.0)
    cards = Cards(db, panel, cfg.owner_id)

    async def handle(event):
        is_callback = isinstance(event, CallbackQuery)
        msg = event if isinstance(event, Message) else event.message
        if not isinstance(msg, Message) or msg.chat.type != "private":
            return
        user = event.from_user
        uid = user.id
        if msg.chat.id != uid:
            return
        owner = uid == cfg.owner_id
        data = (event.data or "") if is_callback else ""
        if owner and (not is_callback or not data.startswith("confirm:")):
            cards.confirmation = None
        if owner and (not is_callback or not data.startswith("backup_go:")):
            confirmations.clear("backup")
        if owner and (not is_callback or not data.startswith("bcast_go:")):
            confirmations.clear("broadcast")
        if owner and (not is_callback or not data.startswith("req_go:")):
            confirmations.clear("req")
        s = await db.settings()

        def t(ru, en):
            return ru if s.language == "ru" else en

        async def remember_screen(message_obj):
            mid = getattr(message_obj, "message_id", None)
            if isinstance(mid, int):
                _lru_put(last_screen, uid, mid, max_size=512)
                try:
                    await db.chat_ui_set(uid, screen_mid=mid)
                except Exception as exc:  # noqa: BLE001
                    log.debug("Persist screen_mid skipped: %s", type(exc).__name__)

        async def clear_prev_screen(bot_obj, skip_id=None):
            prev_id = last_screen.pop(uid, None)
            if prev_id is None:
                try:
                    prev_id, _ = await db.chat_ui_get(uid)
                except Exception:  # noqa: BLE001
                    prev_id = None
            if isinstance(prev_id, int) and prev_id != skip_id:
                try:
                    await bot_obj.delete_message(uid, prev_id)
                except Exception as exc:  # noqa: BLE001 - old message may already be deleted
                    log.debug("Delete previous screen skipped: %s", type(exc).__name__)
            try:
                await db.chat_ui_set(uid, screen_mid=None)
            except Exception as exc:  # noqa: BLE001
                log.debug("Clear screen_mid skipped: %s", type(exc).__name__)

        back = [(t("✖️ Закрыть", "✖️ Close"), "close_qr")]

        async def replace_screen_before_send():
            if is_callback:
                try:
                    await msg.delete()
                except TelegramBadRequest:
                    pass
                if last_screen.get(uid) == msg.message_id:
                    last_screen.pop(uid, None)
            await clear_prev_screen(event.bot, skip_id=msg.message_id)

        async def show(body, items=None, copy=None, force_new=False, columns=1):
            markup = buttons(items if items is not None else back, columns=columns)
            if copy and len(copy) <= 256:
                markup.inline_keyboard.insert(
                    0,
                    [
                        InlineKeyboardButton(
                            text="📋 " + t("Скопировать", "Copy"),
                            copy_text=CopyTextButton(text=copy),
                        )
                    ],
                )
            text_body = body[:4000]
            has_media = bool(msg.photo or msg.video or msg.animation or msg.document)
            can_edit = is_callback and not force_new and not has_media
            if can_edit:
                try:
                    await msg.edit_text(
                        text_body,
                        reply_markup=markup,
                        link_preview_options=LinkPreviewOptions(is_disabled=True),
                    )
                    await remember_screen(msg)
                    return
                except TelegramBadRequest as exc:
                    if "message is not modified" in str(exc).lower():
                        await remember_screen(msg)
                        return
            await replace_screen_before_send()
            sent = await msg.answer(
                text_body,
                reply_markup=markup,
                link_preview_options=LinkPreviewOptions(is_disabled=True),
                protect_content=True,
            )
            await remember_screen(sent)

        def link(client):
            return str(cfg.subscription_base).rstrip("/") + "/" + quote(client["subId"], safe="")

        action = ""
        try:
            fix_submission: tuple[str, str] | None = None
            if isinstance(event, Message):
                raw = (msg.text or "").strip()
                prev_pending = pending.pop(uid, "")
                action = prev_pending if (owner or prev_pending.startswith("fix:")) else ""
                if raw in ("/start", "/menu", "/cancel") or raw.startswith("/start "):
                    action = "home"
                    try:
                        await msg.delete()
                    except Exception as exc:  # noqa: BLE001 - clean command echo
                        log.debug("Delete command echo skipped: %s", type(exc).__name__)
                elif raw == "/fix":
                    action = "fix"
                    try:
                        await msg.delete()
                    except Exception as exc:  # noqa: BLE001 - clean command echo
                        log.debug("Delete command echo skipped: %s", type(exc).__name__)
                elif owner and raw in ("/settings", "/audit"):
                    action = raw[1:]
                    try:
                        await msg.delete()
                    except Exception as exc:  # noqa: BLE001 - clean command echo
                        log.debug("Delete command echo skipped: %s", type(exc).__name__)
                elif raw in MENU_TEXT_MAP:
                    action = MENU_TEXT_MAP[raw]
                    try:
                        await msg.delete()
                    except Exception as exc:  # noqa: BLE001 - clean chat button echo
                        log.debug("Delete button echo skipped: %s", type(exc).__name__)
                elif action.startswith("fix:"):
                    fix_submission = (action[4:], raw)
                    action = "fix_submit"
                    try:
                        await msg.delete()
                    except Exception as exc:  # noqa: BLE001 - clean user input echo
                        log.debug("Delete user input echo skipped: %s", type(exc).__name__)
                elif action:
                    try:
                        await msg.delete()
                    except Exception as exc:  # noqa: BLE001 - clean user input echo
                        log.debug("Delete user input echo skipped: %s", type(exc).__name__)
                    if action == "broadcast_self":
                        payload = _extract_broadcast_payload(msg)
                        if not payload:
                            raise ValueError()
                        await _send_broadcast_item(
                            event.bot,
                            cfg.owner_id,
                            payload,
                            prefix=f"📢 {BRAND}",
                        )
                        return await show(
                            t("✅ Тестовая рассылка отправлена вам.", "✅ Test broadcast sent to you.")
                        )
                    elif action == "broadcast":
                        payload = _extract_broadcast_payload(msg)
                        if not payload:
                            raise ValueError()
                        recipients = await db.rows("SELECT uid FROM users WHERE uid!=:o", o=cfg.owner_id)
                        if not recipients:
                            return await show(
                                t(
                                    "Нет привязанных пользователей для рассылки.",
                                    "No bound users to broadcast to.",
                                )
                            )
                        key = confirmations.issue("broadcast", payload)
                        preview_buttons = [
                            (
                                t(
                                    f"✅ Отправить ({len(recipients)})",
                                    f"✅ Send ({len(recipients)})",
                                ),
                                "bcast_go:" + key,
                            ),
                            (t("❌ Отмена", "❌ Cancel"), "close_qr"),
                        ]
                        preview_prefix = f"{BRAND} • " + t(
                            f"Предпросмотр рассылки (получателей: {len(recipients)})",
                            f"Broadcast preview (recipients: {len(recipients)})",
                        )
                        if payload["kind"] == "text":
                            return await show(
                                f"{preview_prefix}:\n\n{payload['text']}",
                                preview_buttons,
                            )
                        await clear_prev_screen(event.bot, skip_id=msg.message_id)
                        sent_preview = await _send_broadcast_item(
                            event.bot,
                            uid,
                            payload,
                            prefix=preview_prefix,
                            reply_markup=buttons(preview_buttons),
                        )
                        await remember_screen(sent_preview)
                        return sent_preview
                    elif action.startswith("rebind:"):
                        return await cards.handle(
                            uid, action, show, t, link, event.bot, pending, s.timezone, raw
                        )
                    elif action.startswith("set:"):
                        await db.change(action[4:], raw)
                        await reschedule()
                        action = "settings"
                if not action:
                    if not raw:
                        return
                    action = "home"
                    try:
                        await msg.delete()
                    except Exception as exc:  # noqa: BLE001
                        log.debug("Delete fallback echo skipped: %s", type(exc).__name__)
            else:
                if event.data != "self_json":
                    await event.answer()
                pending.pop(uid, None)
                action = event.data
            if not owner and not await db.rows("SELECT 1 FROM users WHERE uid=:uid", uid=uid):
                if isinstance(event, Message):
                    now_ts = int(time.time())
                    claimed_notify = False
                    try:
                        async with db.write() as c:
                            if await c.scalar(text("SELECT 1 FROM users WHERE uid=:uid"), {"uid": uid}):
                                return
                            prev = (
                                (
                                    await c.execute(
                                        text("SELECT state,notified_at FROM join_requests WHERE uid=:u"),
                                        {"u": uid},
                                    )
                                )
                                .mappings()
                                .first()
                            )
                            prev_notified = (
                                int(prev["notified_at"] or 0)
                                if prev and prev["state"] == "pending"
                                else 0
                            )
                            should_notify = uid not in notifying_join and (
                                not prev
                                or prev["state"] != "pending"
                                or (now_ts - prev_notified) > 600
                            )
                            if should_notify:
                                notifying_join.add(uid)
                                claimed_notify = True
                            full_name = (user.full_name or user.first_name or str(uid))[:128]
                            uname = (user.username or "").strip() or None
                            if prev:
                                await c.execute(
                                    text(
                                        "UPDATE join_requests SET username=:un, full_name=:fn, state='pending', "
                                        "updated_at=:now, notified_at=:nt WHERE uid=:u"
                                    ),
                                    {
                                        "u": uid,
                                        "un": uname,
                                        "fn": full_name,
                                        "now": now_ts,
                                        "nt": prev_notified,
                                    },
                                )
                            else:
                                await c.execute(
                                    text(
                                        "INSERT INTO join_requests(uid,username,full_name,state,created_at,updated_at,notified_at) "
                                        "VALUES(:u,:un,:fn,'pending',:now,:now,0)"
                                    ),
                                    {
                                        "u": uid,
                                        "un": uname,
                                        "fn": full_name,
                                        "now": now_ts,
                                    },
                                )
                            if claimed_notify:
                                await audit(c, f"join_request {uid}")
                        if claimed_notify:
                            who = f"@{user.username}" if user.username else t("без @username", "no @username")
                            req_kb = buttons(
                                [
                                    (t("✅ Создать нового клиента", "✅ Create new client"), f"req_ask_new:{uid}"),
                                    (t("🔗 Выбрать клиента 3x-ui", "🔗 Pick 3x-ui client"), f"req_pick:{uid}:0"),
                                    (t("❌ Отклонить", "❌ Deny"), f"req_ask_deny:{uid}"),
                                    (t("📥 Очередь заявок", "📥 Request queue"), "reqs:0"),
                                ]
                            )
                            try:
                                await event.bot.send_message(
                                    cfg.owner_id,
                                    f"🔔 {BRAND} • "
                                    + t("Заявка на доступ\n\n", "Access request\n\n")
                                    + f"Пользователь: {who}\n"
                                    + f"Имя: {user.full_name or '—'}\n"
                                    + f"Telegram ID: {uid}",
                                    reply_markup=req_kb,
                                )
                            except Exception as exc:  # noqa: BLE001 - never block denial reply
                                log.debug("Join request notify failed: %s", type(exc).__name__)
                            else:
                                async with db.write() as c:
                                    await c.execute(
                                        text(
                                            "UPDATE join_requests SET notified_at=:nt "
                                            "WHERE uid=:u AND state='pending'"
                                        ),
                                        {"u": uid, "nt": now_ts},
                                    )
                    finally:
                        if claimed_notify:
                            notifying_join.discard(uid)
                    await msg.answer(
                        t(
                            "Доступ закрыт. Запрос отправлен администратору — ожидайте одобрения.",
                            "Access denied. Request sent to the administrator.",
                        )
                    )
                    return
                raise Denied()
            if action == "close_qr" or (action == "home" and is_callback):
                if is_callback:
                    try:
                        await msg.delete()
                    except TelegramBadRequest:
                        pass
                    last_screen.pop(uid, None)
                    try:
                        await db.chat_ui_set(uid, screen_mid=None)
                    except Exception as exc:  # noqa: BLE001
                        log.debug("Clear closed screen_mid skipped: %s", type(exc).__name__)
                return
            if action == "home":
                await clear_prev_screen(event.bot, skip_id=msg.message_id)
                old_anchor = last_anchor.get(uid)
                if old_anchor is None:
                    try:
                        _, old_anchor = await db.chat_ui_get(uid)
                    except Exception:  # noqa: BLE001
                        old_anchor = None
                sent_anchor = await msg.answer(
                    BRAND,
                    reply_markup=reply_menu(owner),
                )
                new_aid = getattr(sent_anchor, "message_id", None)
                if isinstance(new_aid, int):
                    _lru_put(last_anchor, uid, new_aid, max_size=512)
                    try:
                        await db.chat_ui_set(uid, anchor_mid=new_aid)
                    except Exception as exc:  # noqa: BLE001
                        log.debug("Persist anchor_mid skipped: %s", type(exc).__name__)
                    if isinstance(old_anchor, int) and old_anchor != new_aid:
                        try:
                            await event.bot.delete_message(uid, old_anchor)
                        except Exception as exc:  # noqa: BLE001
                            log.debug("Delete old anchor skipped: %s", type(exc).__name__)
                return
            if action == "site":
                parsed_sub = urlsplit(str(cfg.subscription_base))
                site_url = (
                    f"{parsed_sub.scheme}://{parsed_sub.netloc}/"
                    if parsed_sub.scheme and parsed_sub.netloc
                    else str(cfg.subscription_base)
                )
                return await show(
                    f"{BRAND} • "
                    + t("Сайт", "Website")
                    + f"\n{site_url}\n\n"
                    + t(
                        "Без VPN доступны базовые программы.\n"
                        "При подключённом Sally VPN открываются все разделы и клиенты.",
                        "Basic apps are available without VPN.\n"
                        "Connect Sally VPN to unlock all sections and clients.",
                    ),
                    [
                        (t("🌐 Открыть сайт", "🌐 Open website"), site_url),
                        (t("✖️ Закрыть", "✖️ Close"), "close_qr"),
                    ],
                    copy=site_url,
                )
            if action == "fix":
                diag_base = str(getattr(cfg, "diag_url", "") or "").strip().rstrip("/")
                if not diag_base:
                    return await show(
                        f"{BRAND} • "
                        + t(
                            "Починить сайт\n\nСервис диагностики сейчас отключён.",
                            "Fix site\n\nSite diagnostics service is currently disabled.",
                        )
                    )
                used_today = 0
                if not owner:
                    used_today = await db.diag_count_recent(uid, int(time.time()) - 86400)
                    if used_today >= USER_DIAG_DAILY_LIMIT:
                        return await show(
                            f"{BRAND} • "
                            + t(
                                f"Починить сайт\n\nВы использовали лимит проверок за 24 часа ({used_today}/{USER_DIAG_DAILY_LIMIT}). Попробуйте позже.",
                                f"Fix site\n\nYou reached the 24h check limit ({used_today}/{USER_DIAG_DAILY_LIMIT}). Try again later.",
                            )
                        )
                scope_labels: list[str] = []
                try:
                    inbound_names = (
                        await panel.inbounds() if hasattr(panel, "inbounds") else {}
                    )
                except PanelError:
                    inbound_names = {}
                sdata_fix: dict = {}
                if hasattr(panel, "sally_data"):
                    try:
                        sdata_fix = await panel.sally_data() or {}
                    except PanelError:
                        sdata_fix = {}
                user_email = ""
                user_inbounds: list[int] = []
                try:
                    rec = await account(db, panel, uid)
                    user_email = str((rec.get("client") or {}).get("email") or "")
                    user_inbounds = list(rec.get("inboundIds") or [])
                except (Denied, PanelError):
                    if owner:
                        user_inbounds = list(inbound_names.keys())
                if user_email:
                    for pname in sdata_fix.get("profiles_by_email", {}).get(
                        user_email.casefold(), []
                    ):
                        if pname not in scope_labels:
                            scope_labels.append(str(pname))
                elif owner:
                    for p in sdata_fix.get("profiles") or []:
                        if isinstance(p, dict) and p.get("enabled", True) and p.get("remark"):
                            scope_labels.append(str(p["remark"]))
                for iid in user_inbounds:
                    name = inbound_names.get(iid)
                    if name and name not in scope_labels:
                        scope_labels.append(str(name))
                scope_map: dict[str, str] = {}
                scope_items: list[tuple[str, str]] = [
                    (t("🌐 На всех", "🌐 All servers"), "fix_scope:all")
                ]
                for idx, lbl in enumerate(scope_labels[:12]):
                    key = str(idx)
                    scope_map[key] = lbl
                    scope_items.append((lbl, f"fix_scope:{key}"))
                _lru_put(fix_scopes, uid, scope_map, max_size=512)
                quota_hint = ""
                if not owner:
                    quota_hint = t(
                        f"\nОсталось проверок сегодня: {max(0, USER_DIAG_DAILY_LIMIT - used_today)}/{USER_DIAG_DAILY_LIMIT}",
                        f"\nChecks left today: {max(0, USER_DIAG_DAILY_LIMIT - used_today)}/{USER_DIAG_DAILY_LIMIT}",
                    )
                return await show(
                    f"{BRAND} • "
                    + t("Починить сайт", "Fix site")
                    + "\n\n"
                    + t(
                        "Выберите, на каком подключении не работает сайт:",
                        "Choose which server/connection has the issue:",
                    )
                    + quota_hint,
                    scope_items + back,
                    columns=2,
                )
            if action.startswith("fix_scope:"):
                key = action.split(":", 1)[1]
                all_label = t("🌐 На всех", "🌐 All servers")
                scope_label = (
                    all_label if key == "all" else fix_scopes.get(uid, {}).get(key, all_label)
                )
                _lru_put(pending, uid, f"fix:{scope_label}", max_size=512)
                return await show(
                    f"{BRAND} • "
                    + t("Починить сайт", "Fix site")
                    + f"\n{t('Локация', 'Location')}: {scope_label}\n\n"
                    + t(
                        "Отправьте ссылку на сайт и коротко опишите проблему одним сообщением "
                        "(например: `example.com не грузятся картинки`).\n"
                        "Для отмены отправьте /cancel.",
                        "Send the site URL and a brief description in one message "
                        "(e.g. `example.com images do not load`).\nSend /cancel to abort.",
                    ),
                    [(t("← Назад", "← Back"), "fix"), *back],
                )
            if action == "fix_submit" and fix_submission is not None:
                scope_label, raw_fix = fix_submission
                diag_base = str(getattr(cfg, "diag_url", "") or "").strip().rstrip("/")
                if not diag_base:
                    return await show(
                        t("Сервис диагностики сейчас отключён.", "Diagnostics service is disabled.")
                    )
                if not owner:
                    used = await db.diag_count_recent(uid, int(time.time()) - 86400)
                    if used >= USER_DIAG_DAILY_LIMIT:
                        return await show(
                            t(
                                f"Вы использовали лимит проверок за 24 часа ({used}/{USER_DIAG_DAILY_LIMIT}).",
                                f"You reached the 24h check limit ({used}/{USER_DIAG_DAILY_LIMIT}).",
                            )
                        )
                try:
                    target_url, note = extract_url_and_note(raw_fix)
                    target_host = (urlsplit(target_url).hostname or "").lower()
                    await asyncio.to_thread(resolve_public_ips, target_host)
                except InvalidTargetError as exc:
                    _lru_put(pending, uid, f"fix:{scope_label}", max_size=512)
                    return await show(
                        f"{BRAND} • ⚠️ {exc}\n\n"
                        + t(
                            "Попробуйте отправить корректную публичную ссылку или /cancel.",
                            "Please send a valid public URL or /cancel.",
                        ),
                        [(t("← Назад", "← Back"), "fix"), *back],
                    )
                await show(
                    f"{BRAND} • ⏳ "
                    + t(
                        f"Проверяю {target_host} через браузер и выходы VPN (~15–20 сек)...",
                        f"Checking {target_host} via browser and VPN exits (~15–20s)...",
                    ),
                    [],
                )
                try:
                    if diag_client is not None:
                        resp = await diag_client.post(
                            diag_base + "/check",
                            json={"url": target_url, "scope": scope_label, "note": note},
                            timeout=75.0,
                        )
                    else:
                        async with httpx.AsyncClient(timeout=75.0, trust_env=False) as hc:
                            resp = await hc.post(
                                diag_base + "/check",
                                json={"url": target_url, "scope": scope_label, "note": note},
                            )
                except Exception as exc:  # noqa: BLE001
                    log.warning("Diag worker request failed: %s", type(exc).__name__)
                    return await show(
                        t(
                            "⚠️ Сервис диагностики временно недоступен. Попробуйте позже.",
                            "⚠️ Diagnostics service is temporarily unavailable. Try again later.",
                        )
                    )
                if resp.status_code == 429:
                    return await show(
                        t(
                            "⏳ Сейчас выполняется другая проверка. Повторите через 15 секунд.",
                            "⏳ Another check is running right now. Please retry in 15 seconds.",
                        ),
                        [(t("🔄 Попробовать снова", "🔄 Try again"), "fix"), *back],
                    )
                if resp.status_code != 200:
                    err_msg = ""
                    try:
                        err_msg = str(resp.json().get("error") or "")[:160]
                    except Exception:  # noqa: BLE001
                        err_msg = f"HTTP {resp.status_code}"
                    return await show(
                        t(
                            f"⚠️ Не удалось проверить сайт ({err_msg}).",
                            f"⚠️ Failed to check site ({err_msg}).",
                        )
                    )
                report = resp.json()
                ds_key_obj = getattr(cfg, "deepseek_api_key", None)
                ds_key = (
                    ds_key_obj.get_secret_value()
                    if hasattr(ds_key_obj, "get_secret_value")
                    else str(ds_key_obj or "")
                )
                ds_model = str(getattr(cfg, "deepseek_model", "deepseek-chat") or "deepseek-chat")
                triage = (
                    await call_deepseek_triage(
                        report, ds_key, model=ds_model, client=diag_client
                    )
                    if ds_key
                    else None
                )
                u_rows = await db.rows("SELECT email FROM users WHERE uid=:u", u=uid)
                u_email = str(u_rows[0]["email"]) if u_rows else ""
                req_id = await db.diag_create(
                    uid, user.username, u_email or None, scope_label, target_url, note
                )
                who = (
                    f"@{user.username}" if user.username else f"ID {uid}"
                ) + (f" ({u_email})" if u_email else "")
                owner_body, copy_domains = format_owner_diag_message(
                    report, triage, reporter=who, scope=scope_label, req_id=req_id
                )
                owner_btns: list[tuple[str, str]] = []
                if uid != cfg.owner_id:
                    owner_btns.append(
                        (
                            t("✅ Сообщить пользователю", "✅ Notify user"),
                            f"fix_notify:{req_id}",
                        )
                    )
                owner_btns.extend(back)
                if uid == cfg.owner_id:
                    return await show(
                        owner_body,
                        owner_btns,
                        copy=copy_domains or None,
                        force_new=True,
                    )
                owner_markup = buttons(owner_btns)
                if copy_domains and len(copy_domains) <= 256:
                    owner_markup.inline_keyboard.insert(
                        0,
                        [
                            InlineKeyboardButton(
                                text="📋 " + t("Скопировать домены", "Copy domains"),
                                copy_text=CopyTextButton(text=copy_domains),
                            )
                        ],
                    )
                try:
                    await event.bot.send_message(
                        cfg.owner_id,
                        owner_body,
                        reply_markup=owner_markup,
                        link_preview_options=LinkPreviewOptions(is_disabled=True),
                    )
                except Exception as exc:  # noqa: BLE001
                    log.warning("Send diag card to owner failed: %s", type(exc).__name__)
                    try:
                        await db.diag_mark_failed(req_id)
                    except Exception as db_exc:  # noqa: BLE001
                        log.debug("Mark failed diag request skipped: %s", type(db_exc).__name__)
                    return await show(
                        f"{BRAND} • ⚠️ "
                        + t(
                            f"Проверка {target_host} выполнена, но не удалось доставить отчёт администратору. Попробуйте позже.",
                            f"Diagnostics for {target_host} completed, but failed to deliver the report to the administrator. Please try again later.",
                        ),
                        [(t("🔄 Попробовать снова", "🔄 Try again"), "fix"), *back],
                    )
                user_reply = (
                    str(triage.get("user_reply_ru") or "").strip() if isinstance(triage, dict) else ""
                )
                return await show(
                    f"{BRAND} • ✅ "
                    + t(
                        f"Проверка {target_host} завершена и отправлена администратору!",
                        f"Diagnostics for {target_host} sent to the administrator!",
                    )
                    + (f"\n\n{user_reply}" if user_reply else "")
                    + "\n\n"
                    + t(
                        "Мы напишем вам, как только настроим обход.",
                        "We'll notify you as soon as routing is updated.",
                    )
                )
            if action.startswith("fix_notify:"):
                if not owner:
                    raise Denied()
                req_id = int(action.split(":", 1)[1])
                if req_id in notifying_diag:
                    return await show(
                        t(
                            "⏳ Уведомление уже отправляется...",
                            "⏳ Notification is already being sent...",
                        )
                    )
                notifying_diag.add(req_id)
                try:
                    req = await db.diag_get(req_id)
                    if not req:
                        return await show(t("Заявка не найдена.", "Request not found."))
                    if req["notified_at"] is not None or req["status"] == "notified":
                        return await show(
                            t("Пользователь уже был уведомлён.", "User was already notified.")
                        )
                    host_label = (urlsplit(req["url"]).hostname or req["url"]).lower()
                    try:
                        await event.bot.send_message(
                            req["uid"],
                            f"{BRAND}\n✅ "
                            + t(
                                f"Сайт {host_label} настроен! Обновите страницу (при необходимости переподключите VPN).",
                                f"Site {host_label} has been fixed! Refresh the page (or reconnect VPN if needed).",
                            ),
                            link_preview_options=LinkPreviewOptions(is_disabled=True),
                        )
                    except Exception as exc:  # noqa: BLE001
                        log.warning("Notify user %s failed: %s", req["uid"], type(exc).__name__)
                        return await show(
                            t(
                                "⚠️ Не удалось отправить уведомление пользователю.",
                                "⚠️ Could not deliver notification to the user.",
                            ),
                            [
                                (t("🔄 Повторить отправку", "🔄 Retry notify"), f"fix_notify:{req_id}"),
                                *back,
                            ],
                        )
                    await db.diag_mark_notified(req_id)
                finally:
                    notifying_diag.discard(req_id)
                return await show(
                    f"{BRAND}\n✅ "
                    + t(
                        f"Пользователь уведомлён о починке {host_label}.",
                        f"User notified about {host_label}.",
                    )
                )
            if action == "help" or action.startswith("help:"):
                platform = action.split(":", 1)[1] if ":" in action else ""
                guides = {
                    "ios": (
                        "iOS (iPhone / iPad)",
                        (
                            "1. Нажмите «👤 Моя подписка» → «📲 Открыть страницу».\n"
                            "2. На странице выберите Happ, Incy, V2RayTun, Shadowrocket или Streisand.\n"
                            "3. Если встроенный браузер Telegram не открывает приложение — откройте ссылку в Safari.\n\n"
                            "🍎 Нет нужного приложения в российском App Store?\n"
                            "Настройки → Apple ID → Контент и покупки → Просмотреть → Страна/регион → "
                            "Казахстан или Нидерланды, способ оплаты «Нет» (если нет активных подписок). "
                            "Или войдите во второй бесплатный Apple ID только в App Store.\n\n"
                            "⚠️ Не передавайте ссылку посторонним."
                        ),
                    ),
                    "android": (
                        "Android",
                        (
                            "1. Нажмите «👤 Моя подписка» → «📲 Открыть страницу».\n"
                            "2. Установите Happ, Incy, V2RayTun, V2RayNG или Hiddify.\n"
                            "3. Нажмите на свой клиент на странице — подписка добавится в 1 тап.\n"
                            "4. Если сервер перестал отвечать — нажмите ↻ «Обновить подписку».\n\n"
                            "⚠️ Не передавайте ссылку посторонним."
                        ),
                    ),
                    "windows": (
                        "Windows",
                        (
                            "1. Нажмите «👤 Моя подписка» → «📲 Открыть страницу».\n"
                            "2. Скачайте клиент с GitHub (Happ, Incy, Hiddify, FlClash или v2rayN).\n"
                            "3. Для Happ / Incy / Hiddify / FlClash нажмите кнопку клиента на странице.\n"
                            "4. Для v2rayN скопируйте ссылку и вставьте через Ctrl+V.\n\n"
                            "⚠️ Не передавайте ссылку посторонним."
                        ),
                    ),
                    "macos": (
                        "macOS",
                        (
                            "1. Нажмите «👤 Моя подписка» → «📲 Открыть страницу».\n"
                            "2. Установите Happ, Incy, V2RayTun, V2Box, Hiddify или FlClash.\n"
                            "3. Нажмите на выбранный клиент на странице — подписка добавится автоматически.\n"
                            "4. Если приложения нет в РФ App Store — см. смену региона на Казахстан/Нидерланды без карты.\n\n"
                            "⚠️ Не передавайте ссылку посторонним."
                        ),
                    ),
                    "linux": (
                        "Linux",
                        (
                            "1. Нажмите «👤 Моя подписка» → «📲 Открыть страницу».\n"
                            "2. Скачайте клиент с GitHub (Happ, Incy, Hiddify, FlClash или v2rayN).\n"
                            "3. Нажмите кнопку клиента или скопируйте ссылку подписки вручную.\n\n"
                            "⚠️ Не передавайте ссылку посторонним."
                        ),
                    ),
                }
                if platform in guides:
                    title, body = guides[platform]
                    return await show(
                        f"{BRAND} • {t('Инструкция', 'Guide')} — {title}\n\n{body}",
                        [
                            (t("👤 Моя подписка", "👤 Subscription"), "sub"),
                            (t("← Другие платформы", "← Platforms"), "help"),
                        ],
                    )
                return await show(
                    f"{BRAND} • {t('Инструкции', 'Help')}\n\n"
                    + t(
                        "Выберите ваше устройство:\n\n"
                        "Подсказка: при обычных обновлениях серверов ничего переустанавливать не нужно — "
                        "достаточно нажать «Обновить подписку» в приложении.",
                        "Choose your device:\n\n"
                        "Tip: refresh your subscription in the app to get updated servers automatically.",
                    ),
                    [
                        ("iOS", "help:ios"),
                        ("Android", "help:android"),
                        ("Windows", "help:windows"),
                        ("macOS", "help:macos"),
                        ("Linux", "help:linux"),
                        (t("👤 Моя подписка", "👤 Subscription"), "sub"),
                    ],
                    columns=2,
                )
            if action == "self_rotate_ask":
                rec = await account(db, panel, uid)
                row = await binding(db, str(uid))
                if (row["email"], row["identity"]) != (
                    rec["client"]["email"], identity(rec["client"])
                ):
                    return await show(t("Откройте подписку снова.", "Open your subscription again."))
                key = confirmations.issue(
                    ("self_rotate", uid), (reference(row), link(rec["client"]))
                )
                return await show(
                    f"{BRAND} • {t('Перевыпустить ссылку', 'Rotate subscription link')}\n\n"
                    + t(
                        "Старая ссылка перестанет обновляться (утечку закроет).\n"
                        "Лимиты, серверы и статистика сохранятся.\n\n"
                        "После подтверждения нужно будет 1 раз удалить старую подписку в клиенте и добавить новую кнопкой «📲 Открыть страницу».",
                        "The old link will stop updating. Quotas, servers, and usage remain intact.\n"
                        "Re-add the new link in your app once after confirming.",
                    ),
                    [
                        (t("✅ Подтвердить перевыпуск", "✅ Confirm rotate"), f"self_rotate_go:{key}"),
                        (t("← Отмена", "← Cancel"), "sub"),
                    ],
                )
            if action.startswith("self_rotate_go:"):
                ok_ticket, saved = confirmations.consume(("self_rotate", uid), action[15:])
                if not ok_ticket:
                    return await show(
                        t("Подтверждение устарело. Откройте подписку снова.", "Confirmation expired."),
                        [(t("👤 Моя подписка", "👤 Subscription"), "sub")],
                    )
                ref, old_url = saved
                try:
                    row = await binding(db, ref)
                    after, confirmed, uncertain = await rotate_client_sub_id(
                        db, panel, row, self_service=True
                    )
                except Conflict:
                    return await show(
                        t(
                            "Привязка изменилась или ссылка уже перевыпускается. Откройте подписку снова.",
                            "Binding changed or rotation is in progress. Open your subscription again.",
                        ),
                        [(t("👤 Моя подписка", "👤 Subscription"), "sub")],
                    )
                if not confirmed:
                    return await show(
                        t(
                            "⚠️ Не удалось подтвердить смену ссылки в 3x-ui. Повторите позже.",
                            "⚠️ Could not confirm link rotation in 3x-ui. Try again later.",
                        ),
                        [(t("👤 Моя подписка", "👤 Subscription"), "sub")],
                    )
                qr_cache.pop(old_url, None)
                sub_url = link(after)
                note = (
                    t("\n⚠️ Часть нод ещё синхронизируется — подождите минуту.", "\n⚠️ Nodes syncing.")
                    if uncertain
                    else ""
                )
                markup = buttons(
                    [
                        (t("📲 Открыть страницу", "📲 Open page"), sub_url),
                        (t("✖️ Закрыть", "✖️ Close"), "close_qr"),
                    ]
                )
                if len(sub_url) <= 256:
                    markup.inline_keyboard.insert(
                        0,
                        [
                            InlineKeyboardButton(
                                text="📋 " + t("Скопировать новую ссылку", "Copy new link"),
                                copy_text=CopyTextButton(text=sub_url),
                            )
                        ],
                    )
                await replace_screen_before_send()
                caption = (
                    f"{BRAND} • ✅ {t('Новая ссылка готова', 'New link ready')}{note}\n\n"
                    + t(
                        "Удалите старую подписку в клиенте и добавьте эту:\n",
                        "Remove the old subscription in your app and add this one:\n",
                    )
                    + sub_url
                )
                qr_bytes = await asyncio.to_thread(make_qr_png, sub_url)
                sent = await msg.answer_photo(
                    BufferedInputFile(qr_bytes, filename="QR.png"),
                    caption=caption[:1024],
                    reply_markup=markup,
                    protect_content=True,
                )
                await remember_screen(sent)
                return sent
            if action in ("sub", "self_json", "qr"):
                try:
                    rec = await account(db, panel, uid)
                except Denied:
                    if is_callback and action == "self_json":
                        await event.answer()
                    if not owner:
                        raise
                    return await show(
                        f"{BRAND}\n"
                        + t(
                            "Ваш Telegram ещё не привязан к клиенту 3x-ui.\n\n"
                            "Откройте «👥 Клиенты» и нажмите на свой профиль, чтобы привязать его в 1 клик.",
                            "Your Telegram is not bound to a 3x-ui client yet.\n\n"
                            "Open «👥 Clients» and tap your profile to link it in 1 tap.",
                        ),
                        [
                            (t("👥 Клиенты", "👥 Clients"), "users"),
                            *back,
                        ],
                    )
                client = rec["client"]
                if action in ("sub", "self_json"):
                    auto_json_state: bool | None = None
                    if hasattr(panel, "sally_data"):
                        try:
                            sdata = await panel.sally_data()
                            if isinstance(sdata, dict) and "auto_json_by_email" in sdata:
                                auto_json_state = bool(
                                    sdata["auto_json_by_email"].get(
                                        client["email"].casefold(), False
                                    )
                                )
                        except PanelError:
                            auto_json_state = None
                    if action == "self_json":
                        if auto_json_state is None or not hasattr(panel, "set_sally_auto_json"):
                            if is_callback:
                                await event.answer(
                                    t("Недоступно для текущей панели.", "Unavailable on this panel."),
                                    show_alert=True,
                                )
                            return
                        new_val = not auto_json_state
                        try:
                            await panel.set_sally_auto_json(client["email"], new_val)
                        except PanelError:
                            if is_callback:
                                await event.answer(
                                    t(
                                        "Не удалось обновить настройку в 3x-ui.",
                                        "Failed to update setting in 3x-ui.",
                                    ),
                                    show_alert=True,
                                )
                            return
                        auto_json_state = new_val
                        async with db.write() as c:
                            await audit(c, f"self.auto_json {uid} {int(new_val)}")
                        if is_callback:
                            await event.answer(
                                t(
                                    "✅ Авто-JSON включён! Обновите подписку в Happ / INCY / v2rayTun",
                                    "✅ Auto-JSON ON! Refresh subscription in Happ / INCY / v2rayTun",
                                )
                                if new_val
                                else t(
                                    "✅ Штатная подписка включена. Обновите подписку в клиенте",
                                    "✅ Standard subscription enabled. Refresh in your app",
                                ),
                            )
                    sub_url = link(client)
                    meta_line = "🟢 " + t("Активна", "Active")
                    try:
                        usage = await panel.traffic(client["email"])
                        if isinstance(usage, (dict, list)):
                            up, down, total_text, date, _ = format_client_quota(
                                client, usage, s.timezone
                            )
                            used = up + down
                            meta_line += f" · {used:.2f} / {total_text} GiB · {t('до', 'until')} {date}"
                    except Exception as exc:  # noqa: BLE001 - still deliver link if stats hiccup
                        log.debug("Sub traffic lookup skipped: %s", type(exc).__name__)
                    fmt_line = ""
                    if auto_json_state is True:
                        fmt_line = "\n⚡ " + t(
                            "Формат: Авто-JSON (Happ / INCY / v2rayTun)",
                            "Format: Auto-JSON (Happ / INCY / v2rayTun)",
                        )
                    elif auto_json_state is False:
                        fmt_line = "\n📄 " + t(
                            "Формат: Штатная подписка",
                            "Format: Standard subscription",
                        )
                    inline_rows: list[list[InlineKeyboardButton]] = []
                    row1: list[InlineKeyboardButton] = []
                    if len(sub_url) <= 256:
                        row1.append(
                            InlineKeyboardButton(
                                text="📋 " + t("Скопировать", "Copy"),
                                copy_text=CopyTextButton(text=sub_url),
                            )
                        )
                    row1.append(
                        InlineKeyboardButton(
                            text=t("📲 Открыть", "📲 Open"),
                            url=sub_url,
                        )
                    )
                    inline_rows.append(row1)
                    if auto_json_state is not None:
                        inline_rows.append(
                            [
                                InlineKeyboardButton(
                                    text=(
                                        t("⚡ Авто-JSON: ВКЛ", "⚡ Auto-JSON: ON")
                                        if auto_json_state
                                        else t("⚡ Авто-JSON: ВЫКЛ", "⚡ Auto-JSON: OFF")
                                    ),
                                    callback_data="self_json",
                                )
                            ]
                        )
                    inline_rows.append(
                        [
                            InlineKeyboardButton(
                                text=t("🔄 Новая ссылка", "🔄 Rotate"),
                                callback_data="self_rotate_ask",
                            ),
                            InlineKeyboardButton(
                                text=t("✖️ Закрыть", "✖️ Close"),
                                callback_data="close_qr",
                            ),
                        ]
                    )
                    markup = InlineKeyboardMarkup(inline_keyboard=inline_rows)
                    caption = (
                        f"{BRAND} • {t('Моя подписка', 'Subscription')}\n"
                        f"{meta_line}{fmt_line}\n\n{sub_url}"
                    )
                    if action == "self_json" and is_callback and msg.photo:
                        try:
                            await msg.edit_caption(caption=caption[:1024], reply_markup=markup)
                            await remember_screen(msg)
                            return
                        except TelegramBadRequest as exc:
                            if "message is not modified" in str(exc).lower():
                                await remember_screen(msg)
                                return
                    cached_fid = qr_cache.get(sub_url)
                    photo_payload = (
                        cached_fid
                        if cached_fid
                        else BufferedInputFile(
                            await asyncio.to_thread(make_qr_png, sub_url), filename="QR.png"
                        )
                    )
                    await replace_screen_before_send()
                    sent = await msg.answer_photo(
                        photo_payload,
                        caption=caption[:1024],
                        reply_markup=markup,
                        protect_content=True,
                    )
                    photos = getattr(sent, "photo", None)
                    if isinstance(photos, list) and photos and getattr(photos[-1], "file_id", None):
                        _lru_put(qr_cache, sub_url, photos[-1].file_id, max_size=128)
                    await remember_screen(sent)
                    return sent
                if action == "qr":
                    qr_bytes = await asyncio.to_thread(make_qr_png, link(client))
                    await replace_screen_before_send()
                    sent = await msg.answer_photo(
                        BufferedInputFile(qr_bytes, filename="QR.png"),
                        caption=f"{BRAND} • QR",
                        reply_markup=buttons([(t("✖️ Закрыть QR", "✖️ Close QR"), "close_qr")]),
                        protect_content=True,
                    )
                    await remember_screen(sent)
                    return sent
            if not owner:
                raise Denied()
            if action.partition(":")[0] in (
                "users",
                "card",
                "toggle_json",
                "sally_prof",
                "sp_t",
                "stats",
                "rebind",
                "rotate",
                "block",
                "unblock",
                "send",
                "unlink",
                "confirm",
            ):
                return await cards.handle(
                    uid, action, show, t, link, event.bot, pending, s.timezone
                )
            if action.startswith("bind_self:"):
                target_email = action[10:]
                if not user.username:
                    return await show(
                        t(
                            "У вашего аккаунта Telegram не задан @username.",
                            "Your Telegram account has no @username.",
                        ),
                        [(t("← Пользователи", "← Users"), "users"), *back],
                    )
                client = await approve_invite(db, panel, uid, user.username, target_email)
                return await show(
                    f"{BRAND}\n✅ "
                    + t(
                        f"Клиент {target_email} привязан к вашему Telegram.\n\n",
                        f"Client {target_email} linked to your Telegram.\n\n",
                    )
                    + link(client),
                    copy=link(client),
                    force_new=True,
                )
            if action.startswith("bind_pick:"):
                target_email = action[10:]
                owner_bound = bool(await db.rows("SELECT 1 FROM users WHERE uid=:uid", uid=uid))
                req_count_rows = await db.rows(
                    "SELECT COUNT(*) AS n FROM join_requests WHERE state='pending'"
                )
                pending_reqs = req_count_rows[0]["n"] if req_count_rows else 0
                pick_buttons = []
                if not owner_bound and len(f"bind_self:{target_email}".encode()) <= 64:
                    pick_buttons.append(
                        (t("⚡ Привязать к себе", "⚡ Link to myself"), f"bind_self:{target_email}")
                    )
                pick_buttons.append(
                    (
                        t(
                            f"📥 Заявки ({pending_reqs})" if pending_reqs else "📥 Очередь заявок",
                            f"📥 Requests ({pending_reqs})" if pending_reqs else "📥 Request queue",
                        ),
                        "reqs:0",
                    )
                )
                bot_link, share_bot = await _bot_share_link(event.bot)
                if share_bot:
                    pick_buttons.append((t("📤 Поделиться ботом", "📤 Share bot"), share_bot))
                pick_buttons.extend([(t("← Пользователи", "← Users"), "users"), *back])
                prompt = (
                    f"{BRAND} • "
                    + t(
                        f"Клиент {target_email} не привязан к Telegram\n\n"
                        "Отправьте человеку общую ссылку на бота — когда он нажмёт Start, "
                        "его заявка появится в «📥 Заявки», где вы привяжете его к этому клиенту.",
                        f"Client {target_email} is not linked to Telegram\n\n"
                        "Share the bot link — once the user taps Start, approve and link their request in «📥 Requests».",
                    )
                )
                if bot_link:
                    prompt += f"\n\n🤖 {bot_link}"
                return await show(prompt, pick_buttons, copy=bot_link or None)
            if action == "bcast_test":
                _lru_put(pending, uid, "broadcast_self", max_size=512)
                return await show(
                    f"{BRAND} • "
                    + t(
                        "Тестовая рассылка (только вам)\n\n"
                        "Отправьте текст, фото, видео, GIF или файл (можно с подписью), чтобы посмотреть, как его получат пользователи.\n"
                        "Для отмены отправьте /cancel.",
                        "Test broadcast (to yourself only)\n\n"
                        "Send text, photo, video, GIF, or a file (with optional caption) to preview how users will receive it.\n"
                        "Send /cancel to abort.",
                    )
                )
            if action == "broadcast":
                recipients = await db.rows("SELECT uid FROM users WHERE uid!=:o", o=cfg.owner_id)
                if not recipients:
                    return await show(
                        f"{BRAND} • "
                        + t(
                            "Рассылка\n\nПока нет других пользователей, привязанных к Telegram (кроме вас).\n"
                            "Как только друзья перейдут в бота и вы одобрите их в «👥 Пользователи», рассылка заработает для всех.",
                            "Broadcast\n\nNo other users bound to Telegram yet (besides you).",
                        ),
                        [(t("🧪 Тест на себе", "🧪 Test on myself"), "bcast_test"), *back],
                    )
                _lru_put(pending, uid, "broadcast", max_size=512)
                return await show(
                    f"{BRAND} • "
                    + t(
                        f"Рассылка (получателей: {len(recipients)})\n\n"
                        "Отправьте текст, фото, видео, GIF или файл (можно с подписью) для всех пользователей.\n"
                        "Для отмены отправьте /cancel.",
                        f"Broadcast (recipients: {len(recipients)})\n\n"
                        "Send text, photo, video, GIF, or a file (with optional caption) for all users.\n"
                        "Send /cancel to abort.",
                    ),
                    [(t("🧪 Тест на себе", "🧪 Test on myself"), "bcast_test"), *back],
                )
            if action.startswith("bcast_go:"):
                ok_ticket, payload = confirmations.consume("broadcast", action[9:])
                if not ok_ticket:
                    return await show(t("Подтверждение устарело.", "Confirmation expired."))
                if isinstance(payload, str):
                    payload = {"kind": "text", "file_id": None, "text": payload}
                recipients = await db.rows("SELECT uid FROM users WHERE uid!=:o", o=cfg.owner_id)
                sent_ok = 0
                failed = 0
                for r in recipients:
                    try:
                        await _send_broadcast_item(
                            event.bot,
                            r["uid"],
                            payload,
                            prefix=f"📢 {BRAND}",
                        )
                        sent_ok += 1
                    except Exception as exc:  # noqa: BLE001
                        log.debug("Broadcast failed for %s: %s", r["uid"], type(exc).__name__)
                        failed += 1
                    await asyncio.sleep(0.05)
                async with db.write() as c:
                    await audit(c, f"broadcast {sent_ok}/{len(recipients)}")
                return await show(
                    f"✅ {t('Рассылка завершена', 'Broadcast complete')}: "
                    f"{sent_ok}/{len(recipients)}"
                    + (f" ({t('ошибок', 'failed')}: {failed})" if failed else "")
                )
            if action.startswith("reqs:"):
                offset = max(0, int(action.split(":", 1)[1] or 0))
                rows = await db.rows(
                    "SELECT uid,username,full_name,created_at FROM join_requests "
                    "WHERE state='pending' ORDER BY created_at ASC LIMIT 11 OFFSET :n",
                    n=offset,
                )
                total_rows = await db.rows(
                    "SELECT COUNT(*) AS n FROM join_requests WHERE state='pending'"
                )
                total_req = total_rows[0]["n"] if total_rows else 0
                items = []
                lines = []
                for r in rows[:10]:
                    label_user = f"@{r['username']}" if r["username"] else (r["full_name"] or str(r["uid"]))
                    items.append((f"🔔 {label_user} · {r['uid']}", f"req_card:{r['uid']}"))
                    dt = datetime.fromtimestamp(r["created_at"], ZoneInfo(s.timezone)).strftime(
                        "%d.%m %H:%M"
                    )
                    lines.append(f"🔔 {label_user} ({r['full_name'] or '—'}, ID {r['uid']}) · {dt}")
                nav = []
                if offset:
                    nav.append(("← " + t("Назад", "Prev"), f"reqs:{max(0, offset - 10)}"))
                if len(rows) > 10:
                    nav.append((t("Далее", "Next") + " →", f"reqs:{offset + 10}"))
                body = (
                    f"{BRAND} • {t('Очередь заявок', 'Join requests')} ({total_req})\n\n"
                    + (
                        "\n".join(lines)
                        if lines
                        else t("Ожидающих заявок нет.", "No pending join requests.")
                    )
                )
                return await show(
                    body,
                    items
                    + nav
                    + [
                        (t("🔄 Обновить", "🔄 Refresh"), f"reqs:{offset}"),
                        (t("👥 Пользователи", "👥 Users"), "users"),
                        *back,
                    ],
                )
            if action.startswith("req_card:"):
                target_uid = int(action.split(":", 1)[1])
                req_rows = await db.rows(
                    "SELECT uid,username,full_name,state,created_at FROM join_requests WHERE uid=:u",
                    u=target_uid,
                )
                if not req_rows or req_rows[0]["state"] != "pending":
                    return await show(
                        t("Заявка уже обработана или не найдена.", "Request already handled or not found."),
                        [(t("📥 Очередь заявок", "📥 Request queue"), "reqs:0"), *back],
                    )
                r = req_rows[0]
                who = f"@{r['username']}" if r["username"] else t("без @username", "no @username")
                dt = datetime.fromtimestamp(r["created_at"], ZoneInfo(s.timezone)).strftime(
                    "%d.%m.%Y %H:%M"
                )
                return await show(
                    f"🔔 {BRAND} • {t('Заявка на доступ', 'Access request')}\n\n"
                    f"Пользователь: {who}\n"
                    f"Имя: {r['full_name'] or '—'}\n"
                    f"Telegram ID: {target_uid}\n"
                    f"Время: {dt}",
                    [
                        (t("✅ Создать нового клиента", "✅ Create new client"), f"req_ask_new:{target_uid}"),
                        (t("🔗 Выбрать клиента 3x-ui", "🔗 Pick 3x-ui client"), f"req_pick:{target_uid}:0"),
                        (t("❌ Отклонить", "❌ Deny"), f"req_ask_deny:{target_uid}"),
                        (t("← Очередь заявок", "← Request queue"), "reqs:0"),
                    ],
                )
            if action.startswith("req_pick:"):
                _, raw_uid, raw_off = action.split(":", 2)
                target_uid = int(raw_uid)
                offset = max(0, int(raw_off or 0))
                req_rows = await db.rows(
                    "SELECT uid,username,full_name,state FROM join_requests WHERE uid=:u",
                    u=target_uid,
                )
                if not req_rows or req_rows[0]["state"] != "pending":
                    return await show(
                        t("Заявка уже обработана.", "Request already handled."),
                        [(t("📥 Очередь заявок", "📥 Request queue"), "reqs:0"), *back],
                    )
                all_clients = (
                    await panel.clients_summary()
                    if hasattr(panel, "clients_summary")
                    else []
                )
                bound_emails = {
                    r["email"].casefold() for r in await db.rows("SELECT email FROM users")
                }
                unbound = [c for c in all_clients if c["email"].casefold() not in bound_emails]
                page = unbound[offset : offset + 20]
                items = []
                for c in page:
                    cb = f"req_ask_bind:{target_uid}:{c['email']}"
                    if len(cb.encode()) <= 64:
                        prefix = "" if c.get("enable", True) else "⛔ "
                        items.append((f"{prefix}{c['email']}", cb))
                nav = []
                if offset:
                    nav.append(("←", f"req_pick:{target_uid}:{max(0, offset - 20)}"))
                if offset + 20 < len(unbound):
                    nav.append(("→", f"req_pick:{target_uid}:{offset + 20}"))
                r = req_rows[0]
                who = f"@{r['username']}" if r["username"] else (r["full_name"] or str(target_uid))
                return await show(
                    f"{BRAND} • "
                    + t(
                        f"Выберите существующего клиента 3x-ui для {who} (ID {target_uid}):",
                        f"Pick an existing 3x-ui client for {who} (ID {target_uid}):",
                    ),
                    items + nav + [(t("← К заявке", "← Back to request"), f"req_card:{target_uid}")],
                    columns=2,
                )
            if action.startswith(("req_ask_new:", "req_ask_bind:", "req_ask_deny:")):
                parts = action.split(":", 2)
                mode = parts[0].removeprefix("req_ask_")
                target_uid = int(parts[1])
                target_email = parts[2] if len(parts) > 2 else None
                req_rows = await db.rows(
                    "SELECT uid,username,full_name,state FROM join_requests WHERE uid=:u",
                    u=target_uid,
                )
                if not req_rows or req_rows[0]["state"] != "pending":
                    return await show(
                        t("Заявка уже обработана или не найдена.", "Request already handled."),
                        [(t("📥 Очередь заявок", "📥 Request queue"), "reqs:0"), *back],
                    )
                if mode == "new" and not s.inbounds:
                    return await show(
                        t(
                            "Сначала выберите инбаунды для новых пользователей в разделе «🔌 Инбаунды».",
                            "Select default inbounds in «🔌 Inbounds» first.",
                        ),
                        [(t("🔌 Инбаунды", "🔌 Inbounds"), "inbounds"), (t("← К заявке", "← Back"), f"req_card:{target_uid}")],
                    )
                r = req_rows[0]
                who = f"@{r['username']}" if r["username"] else (r["full_name"] or str(target_uid))
                key = confirmations.issue("req", (mode, target_uid, target_email))
                if mode == "new":
                    preview = (
                        f"{BRAND} • {t('Подтверждение заявки', 'Confirm request')}\n\n"
                        + t(
                            f"Создать нового клиента в 3x-ui для {who} ({r['full_name'] or '—'}, ID {target_uid})?\n"
                            f"Инбаундов по умолчанию: {len(s.inbounds)}\n\n"
                            "Пользователь сразу получит подписку и меню.",
                            f"Create a new 3x-ui client for {who} (ID {target_uid})?\n"
                            f"Default inbounds: {len(s.inbounds)}",
                        )
                    )
                    confirm_label = t("✅ Подтвердить создание", "✅ Confirm create")
                    cancel_cb = f"req_card:{target_uid}"
                elif mode == "bind":
                    preview = (
                        f"{BRAND} • {t('Подтверждение привязки', 'Confirm binding')}\n\n"
                        + t(
                            f"Привязать существующего клиента 3x-ui:\n"
                            f"🔹 {target_email}  ←→  {who} ({r['full_name'] or '—'}, ID {target_uid})\n\n"
                            "Настройки и трафик клиента в 3x-ui не изменятся; пользователь сразу получит свою подписку.",
                            f"Link existing 3x-ui client {target_email} to {who} (ID {target_uid})?",
                        )
                    )
                    confirm_label = t("✅ Подтвердить привязку", "✅ Confirm bind")
                    cancel_cb = f"req_pick:{target_uid}:0"
                else:
                    preview = (
                        f"{BRAND} • {t('Подтверждение отклонения', 'Confirm decline')}\n\n"
                        + t(
                            f"Отклонить заявку от {who} ({r['full_name'] or '—'}, ID {target_uid})?",
                            f"Decline request from {who} (ID {target_uid})?",
                        )
                    )
                    confirm_label = t("❌ Подтвердить отклонение", "❌ Confirm decline")
                    cancel_cb = f"req_card:{target_uid}"
                return await show(
                    preview,
                    [(confirm_label, f"req_go:{key}"), (t("← Назад", "← Back"), cancel_cb)],
                )
            if action.startswith("req_go:"):
                ok_ticket, req_payload = confirmations.consume("req", action[7:])
                if not ok_ticket:
                    return await show(
                        t("Подтверждение устарело. Откройте заявку снова.", "Confirmation expired."),
                        [(t("📥 Очередь заявок", "📥 Request queue"), "reqs:0"), *back],
                    )
                mode, target_uid, target_email = req_payload
                req_rows = await db.rows(
                    "SELECT uid,username,full_name,state FROM join_requests WHERE uid=:u",
                    u=target_uid,
                )
                if not req_rows or req_rows[0]["state"] != "pending":
                    return await show(
                        t("Заявка уже обработана.", "Request already handled."),
                        [(t("📥 Очередь заявок", "📥 Request queue"), "reqs:0"), *back],
                    )
                req = req_rows[0]
                if mode == "deny":
                    await deny_join_request(db, target_uid)
                    try:
                        await event.bot.send_message(
                            target_uid, t("Запрос на доступ отклонён.", "Access request declined.")
                        )
                    except Exception as exc:  # noqa: BLE001
                        log.debug("Join deny notify failed: %s", type(exc).__name__)
                    return await show(
                        t("❌ Заявка отклонена.", "❌ Request declined."),
                        [(t("📥 Очередь заявок", "📥 Request queue"), "reqs:0"), *back],
                    )
                uname = (req["username"] or f"tg{target_uid}").lower()
                client = await approve_invite(
                    db,
                    panel,
                    target_uid,
                    uname,
                    target_email if mode == "bind" else None,
                    join_request=True,
                )
                sub_url = link(client)
                try:
                    await event.bot.send_message(
                        target_uid,
                        f"{BRAND}\n✅ " + t("Доступ одобрен!", "Access approved!"),
                        reply_markup=reply_menu(False),
                    )
                    await event.bot.send_message(
                        target_uid,
                        f"{BRAND} • {t('Моя подписка', 'Subscription')}\n\n{sub_url}",
                        reply_markup=InlineKeyboardMarkup(
                            inline_keyboard=[
                                [
                                    InlineKeyboardButton(
                                        text="📋 " + t("Скопировать", "Copy"),
                                        copy_text=CopyTextButton(text=sub_url),
                                    )
                                ],
                                [
                                    InlineKeyboardButton(
                                        text=t("📲 Открыть (Happ / v2rayN)", "📲 Open (Happ / v2rayN)"),
                                        url=sub_url,
                                    )
                                ],
                            ]
                        ),
                        link_preview_options=LinkPreviewOptions(is_disabled=True),
                        protect_content=True,
                    )
                except Exception as exc:  # noqa: BLE001
                    log.debug("Join approve notify failed: %s", type(exc).__name__)
                verb = (
                    t("Создан и одобрен новый клиент", "Created & approved new client")
                    if mode == "new"
                    else t("Привязан существующий клиент", "Linked existing client")
                )
                return await show(
                    f"✅ {verb}:\n{client['email']} → @{uname} (ID {target_uid})",
                    [
                        (t("📥 Очередь заявок", "📥 Request queue"), "reqs:0"),
                        (t("👥 Пользователи", "👥 Users"), "users"),
                        *back,
                    ],
                )
            if action in ("new", "bind"):
                req_count_rows = await db.rows(
                    "SELECT COUNT(*) AS n FROM join_requests WHERE state='pending'"
                )
                pending_reqs = req_count_rows[0]["n"] if req_count_rows else 0
                extra_btns = []
                if pending_reqs:
                    extra_btns.append(
                        (t(f"📥 Заявки ({pending_reqs})", f"📥 Requests ({pending_reqs})"), "reqs:0")
                    )
                else:
                    extra_btns.append((t("📥 Очередь заявок", "📥 Request queue"), "reqs:0"))
                bot_link, share_bot = await _bot_share_link(event.bot)
                if share_bot:
                    extra_btns.append((t("📤 Поделиться ботом", "📤 Share bot"), share_bot))
                if not s.inbounds:
                    extra_btns.append((t("🔌 Выбрать инбаунды", "🔌 Select inbounds"), "inbounds"))
                prompt = (
                    f"{BRAND} • "
                    + t("Приглашение\n\n", "Invite\n\n")
                    + t(
                        "Поделитесь общей ссылкой на бота — человек нажмёт Start, и его заявка попадёт на ваше одобрение "
                        "(сможете создать нового клиента или привязать к существующему).",
                        "Share the bot link — the user taps Start and enters your approval queue "
                        "(create a new client or link an existing one).",
                    )
                )
                if not s.inbounds:
                    prompt += "\n\n" + t(
                        "⚠️ Чтобы создавать новых клиентов, сначала выберите инбаунды в «🔌 Инбаунды».",
                        "⚠️ Select default inbounds in «🔌 Inbounds» to create new clients.",
                    )
                if bot_link:
                    prompt += f"\n\n🤖 {bot_link}"
                return await show(prompt, extra_btns + back, copy=bot_link or None)
            if action.startswith(("toggle:", "toggle_sp:")) or action in (
                "inbounds",
                "toggle_sjson",
            ):
                if hasattr(panel, "inbounds_info"):
                    info = await panel.inbounds_info()
                    names = {x["id"]: x["remark"] for x in info}
                    enabled_map = {x["id"]: x["enable"] for x in info}
                else:
                    names = await panel.inbounds()
                    enabled_map = {i: True for i in names}
                sally_profiles: list[dict] = []
                sally_available = False
                if hasattr(panel, "sally_data"):
                    try:
                        sdata = await panel.sally_data()
                        if isinstance(sdata, dict) and "profiles" in sdata:
                            sally_profiles = sdata["profiles"]
                            sally_available = True
                    except PanelError:
                        sally_available = False
                if action.startswith("toggle:"):
                    i = int(action.split(":")[1])
                    if i not in names:
                        raise ValueError()
                    s = await db.change("inbounds", sorted(set(s.inbounds) ^ {i}))
                elif action.startswith("toggle_sp:"):
                    pid = int(action.split(":")[1])
                    valid_pids = {p["id"] for p in sally_profiles}
                    if pid not in valid_pids:
                        raise ValueError()
                    s = await db.change(
                        "sally_profiles", sorted(set(s.sally_profiles) ^ {pid})
                    )
                elif action == "toggle_sjson":
                    s = await db.change("sally_auto_json", not s.sally_auto_json)
                items = []
                for i, n in names.items():
                    mark = "✅ " if i in s.inbounds else "▫️ "
                    suffix = "" if enabled_map.get(i, True) else t(" (выкл)", " (off)")
                    items.append((mark + n + suffix, f"toggle:{i}"))
                for p in sally_profiles:
                    mark = "✅ " if p["id"] in s.sally_profiles else "▫️ "
                    suffix = "" if p.get("enabled", True) else t(" (выкл)", " (off)")
                    items.append((mark + p["remark"] + suffix, f"toggle_sp:{p['id']}"))
                if sally_available:
                    json_mark = "✅ " if s.sally_auto_json else "▫️ "
                    items.append(
                        (
                            json_mark
                            + t("⚡ Авто-JSON для новых", "⚡ Auto-JSON for new"),
                            "toggle_sjson",
                        )
                    )
                return await show(
                    f"{BRAND} • "
                    + t(
                        "Инбаунды и автовыбор для новых клиентов",
                        "Inbounds & auto-select for new clients",
                    ),
                    items + back,
                )
            if action == "settings":
                return await show(
                    f"{BRAND} • "
                    + t(
                        "Настройки (0 для лимитов = без ограничений)",
                        "Settings (0 means unlimited for quotas)",
                    ),
                    [(f"{name} · {getattr(s, key)}", "set:" + key) for key, name in FIELDS.items()]
                    + back,
                )
            if action.startswith("set:") and action[4:] in FIELDS:
                _lru_put(pending, uid, action, max_size=512)
                return await show(
                    t("Новое значение • ", "New value • ")
                    + FIELDS[action[4:]]
                    + "\n"
                    + t("Для отмены отправьте /cancel.", "Send /cancel to abort.")
                )
            if action == "backups":
                if not getattr(cfg, "backup_config", None):
                    return await show(
                        t(
                            "📦 Бэкапы отключены. Не задан BACKUP_CONFIG.",
                            "📦 Backups disabled. Set BACKUP_CONFIG.",
                        )
                    )
                rows = await db.rows(
                    "SELECT run,host,target FROM deliveries WHERE ref IS NOT NULL "
                    "ORDER BY rowid DESC LIMIT 36"
                )
                status_line = (
                    t("⏳ Выполняется резервное копирование...", "⏳ Backup in progress...")
                    if backups and backups.running
                    else t(
                        f"🕒 Расписание: {s.backup_time} ({s.timezone})",
                        f"🕒 Schedule: {s.backup_time} ({s.timezone})",
                    )
                )
                history = (
                    "\n".join(" · ".join(map(str, row.values())) for row in rows)
                    or t("Нет записей", "No entries")
                )
                items = []
                if backups and not backups.running:
                    items.append(
                        (t("▶️ Запустить бэкап сейчас", "▶️ Run backup now"), "backup_ask")
                    )
                items.append((t("🔄 Обновить", "🔄 Refresh"), "backups"))
                return await show(
                    f"{BRAND} • " + t("Бэкапы", "Backups") + f"\n{status_line}\n\n{history}",
                    items + back,
                )
            if action == "backup_ask":
                if not getattr(cfg, "backup_config", None) or not backups:
                    return await show(t("Бэкапы отключены.", "Backups disabled."))
                if backups.running:
                    return await show(
                        t("⏳ Бэкап уже выполняется.", "⏳ Backup is already running."),
                        [("←", "backups")],
                    )
                key = confirmations.issue("backup")
                return await show(
                    f"{BRAND} • "
                    + t(
                        "Запустить внеочередное резервное копирование всех серверов сейчас?\n\n"
                        "Процесс выполнится в фоне, бот останется отзывчивым.",
                        "Start a manual backup of all configured servers now?\n\n"
                        "It will run in the background without blocking the bot.",
                    ),
                    [(t("✅ Подтвердить", "✅ Confirm"), "backup_go:" + key), ("←", "backups")],
                )
            if action.startswith("backup_go:"):
                ok_ticket, _ = confirmations.consume("backup", action[10:])
                if not ok_ticket:
                    return await show(
                        t("Подтверждение устарело.", "Confirmation expired."),
                        [("←", "backups")],
                    )
                if not backups or not backups.start_background(manual=True):
                    return await show(
                        t("⏳ Бэкап уже выполняется или отключён.", "⏳ Backup already running or disabled."),
                        [("←", "backups")],
                    )
                return await show(
                    t(
                        "🚀 Резервное копирование запущено в фоне. Отчёт придёт после завершения.",
                        "🚀 Backup started in the background. A report will be sent upon completion.",
                    ),
                    [("←", "backups")],
                )
            if action == "monitor":
                mon_items = [(t("🔄 Обновить", "🔄 Refresh"), "monitor")]
                if str(getattr(cfg, "diag_url", "") or "").strip():
                    mon_items.append((t("🛠 Починить сайт", "🛠 Fix site"), "fix"))
                return await show(
                    monitor.summary,
                    mon_items + back,
                )
            if action == "audit":
                rows = await db.rows(
                    "SELECT datetime(at,'unixepoch'),event FROM audit ORDER BY rowid DESC LIMIT 30"
                )
                return await show(
                    f"{BRAND} • "
                    + t("Журнал событий\n\n", "Audit log\n\n")
                    + (
                        "\n".join(" · ".join(map(str, row.values())) for row in rows)
                        or t("Нет записей", "No entries")
                    )
                )
        except RequestHandled:
            await show(
                t("Заявка уже обработана.", "Request already handled."),
                [(t("📥 Очередь заявок", "📥 Request queue"), "reqs:0"), *back],
            )
        except Denied:
            if owner:
                await show(
                    t(
                        "Операция отклонена: клиент уже привязан или конфликтует с данными 3x-ui.",
                        "Operation rejected: client is already linked or conflicts with 3x-ui.",
                    ),
                    [(t("👥 Клиенты", "👥 Clients"), "users"), *back],
                )
            else:
                await msg.answer(
                    t("Доступ закрыт. Проверьте приглашение.", "Access denied. Check your invitation.")
                )
        except ValueError:
            await show(t("Проверьте введённое значение.", "Check the value."))
        except PanelError:
            await show(
                t(
                    "Не удалось подтвердить данные 3x-ui. Повторите позже.",
                    "Panel data unavailable. Try again later.",
                )
            )
        except Exception as exc:  # noqa: BLE001 - never echo integration errors to Telegram
            log.warning(
                "Handler failed (%s): %s",
                action.split(":", 1)[0] or "unknown",
                type(exc).__name__,
            )
            await show(
                t(
                    "Ошибка операции. Обратитесь к владельцу.",
                    "Operation failed. Contact the owner.",
                )
            )

    dp.message.register(
        handle,
        F.chat.type == "private",
        F.text | F.photo | F.video | F.animation | F.document,
    )
    dp.callback_query.register(handle, F.data)
    return dp
