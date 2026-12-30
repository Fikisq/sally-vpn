# Sally VPN (`sally-vpn`)

Закрытый Telegram-бот, патч для `3x-ui 3.13.0` (Автовыбор `Failover`, Авто-JSON, безопасная CAS-ротация ссылок), диагностика сайтов и автоматический установщик инфраструктуры (`sally-deploy/`).

Один Docker-контейнер объединяет `aiogram 3`, `APScheduler` и внутренний `FastAPI` (`/ready`). Файл SQLite `/data/bot.db` работает в режиме WAL и хранится в постоянном томе хоста. Бот обращается к мастер-панели 3x-ui исключительно через REST API (`HTTPX`), не модифицируя схему базы 3x-ui.

## Окружение разработки (Python 3.13 / 3.14, uv и pip)

Источником зависимостей являются `pyproject.toml` и `uv.lock`. Совместимость проверена на **Python 3.13** и **Python 3.14**. Для совместимости с `pip` поддерживается автогенерируемый `requirements.txt`.

```sh
uv sync --frozen --python 3.13
uv run python scripts/sync_requirements.py --check
uv run pytest tests -q
uv run pytest sally-deploy/tests -q
uv run ruff check src migrations tests deploy scripts sally-deploy
docker compose --env-file .env.example config --no-env-resolution --quiet
```

После изменения `pyproject.toml` / `uv.lock` обновите `requirements.txt`:

```sh
uv run python scripts/sync_requirements.py
```

## Первоначальная установка и запуск

Для автоматического развёртывания всего кластера (мастер + зарубежные ноды + Caddy/HAProxy/UFW/бот) используйте [`sally-deploy/`](sally-deploy/README.md).

Для ручного запуска бота:

1. Создайте локальный `.env` по шаблону `.env.example` (права `0600`, исключён из Git):
   - `BOT_TOKEN` — токен бота Sally VPN;
   - `OWNER_ID` — числовой Telegram ID единственного владельца;
   - `PANEL_URL` — HTTPS-адрес мастер-панели с базовым путём, без `/panel/api`;
   - `PANEL_TOKEN` — отдельный API-токен мастер-панели с нужными правами;
   - `SUBSCRIPTION_BASE` — полный HTTPS-префикс подписки без `subId` (например, `https://master.example.com/sub/`);
   - `BACKUP_CONFIG` — путь `/run/bot/backup.toml` (оставьте пустым, пока не настроены резервные копии).
2. Подготовьте каталоги `data` и `secrets` рядом с `compose.yaml`. В Linux UID `10001` должен иметь право записи в `data` и чтения файлов в `secrets`.
3. Запустите контейнер:
   ```sh
   docker compose up -d --build
   docker compose ps
   ```
   Перед запуском автоматически выполняется `alembic upgrade head`. Проверка готовности `http://127.0.0.1:8080/ready` доступна только внутри контейнера.
4. Откройте личный чат с ботом, отправьте `/start`, выберите инбаунды по умолчанию («Инбаунды») и при необходимости укажите контакт поддержки в «Настройках».

## Возможности меню Sally VPN

Навигация по кнопкам редактирует текущее сообщение (без засорения чата). Все опасные операции защищены одноразовым подтверждением сроком 3 минуты.

- **Регистрация по одобрению:** новые пользователи подают заявку через `/start`, владелец одобряет (новый клиент или привязка существующего) или отклоняет из карточки.
- **Карточка пользователя:** перепривязка email, перевыпуск `subId`, отправка актуальной ссылки и QR, управление Автовыбором/Авто-JSON, блокировка/разблокировка, статистика, отвязка Telegram.
- **Мониторинг:** данные мастер-панели `server/status` и удалённых нод `nodes/overview` (CPU, RAM, диск мастера, аптайм, Xray, онлайн, скорость сети, пинг нод) + пассивная проверка срока TLS-сертификатов.
- **Диагностика сайтов (`diag`):** изолированный контейнер Playwright + эфемерный Xray с anti-SSRF и опциональным триажем через DeepSeek API.
- **Резервное копирование:** расписание (по умолчанию воскресенье `04:00` МСК), ручной запуск в фоне, шифрование AES-256 ZIP или `age`, проверка SHA-256, доставка в Google Drive, SFTP-хранилище и Telegram (разбиение по 45 МБ).

Подробные инструкции по бэкапам, OAuth Google Drive, ключам `age`, обновлению, восстановлению и откату: [docs/operations.md](docs/operations.md). Архитектура проекта: [docs/architecture.md](docs/architecture.md).
