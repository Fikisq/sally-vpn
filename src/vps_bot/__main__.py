import asyncio
import logging
from zoneinfo import ZoneInfo

import uvicorn
from aiogram import Bot
from aiogram.types import BotCommand, InlineKeyboardButton, InlineKeyboardMarkup
from apscheduler.schedulers.asyncio import AsyncIOScheduler
from apscheduler.triggers.cron import CronTrigger
from fastapi import FastAPI, HTTPException
from sqlalchemy.exc import SQLAlchemyError

from .backup import Backups
from .bot import router
from .config import Config
from .db import Store
from .monitor import Monitor
from .panel import Panel


def health(db):
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

    @app.get("/ready")
    async def ready():
        try:
            if not db.path.is_file():
                raise OSError()
            await db.rows("SELECT id FROM settings LIMIT 1")
        except (OSError, SQLAlchemyError):
            raise HTTPException(503, "Storage unavailable") from None
        return {"ready": True}

    return app


async def main():
    cfg = Config()
    # Configuration validation must not include malformed credentials in tracebacks.
    db = Store(cfg.data_dir / "bot.db")
    bot = Bot(cfg.bot_token.get_secret_value())
    panel = Panel(str(cfg.panel_url), cfg.panel_token.get_secret_value())
    scheduler = AsyncIOScheduler(
        job_defaults={"max_instances": 1, "coalesce": True, "misfire_grace_time": 120}
    )

    menu_kb = InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(text="📡 Серверы", callback_data="monitor"),
                InlineKeyboardButton(text="🏠 Меню", callback_data="home"),
            ]
        ]
    )

    async def notify(message):
        await bot.send_message(cfg.owner_id, message, reply_markup=menu_kb)

    monitor = Monitor(db, panel, notify, master_url=str(cfg.panel_url))
    backups = Backups(db, bot, cfg)

    async def backup_job():
        try:
            await backups.run(manual=False)
        except Exception as exc:  # noqa: BLE001 - report type only
            await notify("⚠️ Backup • " + type(exc).__name__)

    async def reminder():
        await notify(
            "📦 Sally VPN: проверьте восстановление архивов локально / Test a local restore."
        )

    async def schedule():
        s = await db.settings()
        zone = ZoneInfo(s.timezone)
        weekday, at = s.backup_time.split()
        hh, mm = map(int, at.split(":"))
        scheduler.add_job(
            monitor.poll, "interval", seconds=s.poll_seconds, id="monitor", replace_existing=True
        )
        if cfg.backup_config:
            scheduler.add_job(
                backup_job,
                CronTrigger(day_of_week=weekday, hour=hh, minute=mm, timezone=zone),
                id="backup",
                replace_existing=True,
            )
            scheduler.add_job(
                reminder,
                CronTrigger(day=s.reminder_day, hour=12, timezone=zone),
                id="reminder",
                replace_existing=True,
            )

    dp = router(cfg, db, panel, monitor, schedule, backups=backups, dedup=True)
    server = uvicorn.Server(
        uvicorn.Config(
            health(db), host="127.0.0.1", port=8080, access_log=False, log_level="warning"
        )
    )
    await schedule()
    scheduler.start()
    try:
        await bot.set_my_commands(
            [
                BotCommand(command="menu", description="Открыть панель управления"),
                BotCommand(command="start", description="Главное меню"),
                BotCommand(command="cancel", description="Отменить ввод"),
            ]
        )
    except Exception as exc:  # noqa: BLE001 - non-critical UI enhancement
        logging.getLogger(__name__).warning("set_my_commands failed: %s", type(exc).__name__)
    polling = asyncio.create_task(
        dp.start_polling(bot, handle_signals=False, close_bot_session=False)
    )
    api = asyncio.create_task(server.serve())

    async def _initial_poll():
        try:
            await monitor.poll()
        except Exception as exc:  # noqa: BLE001 - never crash startup on transient poll error
            logging.getLogger(__name__).warning("Initial poll failed: %s", type(exc).__name__)

    initial = asyncio.create_task(_initial_poll())
    backup_recovery = asyncio.create_task(backups.recover_sftp())
    try:
        done, _ = await asyncio.wait([api, polling], return_when=asyncio.FIRST_COMPLETED)
        for task in done:
            task.result()
    finally:
        scheduler.shutdown(wait=False)
        server.should_exit = True
        if not polling.done():
            await dp.stop_polling()
        initial.cancel()
        backup_recovery.cancel()
        tasks = [initial, backup_recovery, api, polling]
        if backups.task and not backups.task.done():
            backups.task.cancel()
            tasks.append(backups.task)
        await asyncio.gather(*tasks, return_exceptions=True)
        await bot.session.close()
        await panel.http.aclose()
        await db.engine.dispose()


if __name__ == "__main__":
    logging.basicConfig(level=logging.WARNING)
    try:
        asyncio.run(main())
    except Exception as exc:  # noqa: BLE001 - prevent disclosure of configuration
        logging.getLogger(__name__).error("Startup or runtime failure: %s", type(exc).__name__)
        raise SystemExit(1) from None
