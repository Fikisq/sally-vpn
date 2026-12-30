# Sally VPN

Кластер VPN на базе `3x-ui 3.13.0`, Telegram-бот управления и установщик `sally-deploy` (Debian 12/13).

## Установка на чистый сервер

На мастер-ноде от `root`:

```bash
bash <(curl -Ls https://raw.githubusercontent.com/Fikisq/sally-vpn/main/install.sh)
```

После установки управление кластером доступно командой `sudo sally`.

## Что внутри

- [`sally-deploy/`](sally-deploy/README.md) — установщик и меню управления (`HAProxy`, `Caddy`, `UFW`, `VLESS TCP/XHTTP REALITY`, `Hysteria 2`, каскады, `Автовыбор`, деплой бота).
- [`panel/live/`](panel/live/README.md) — патч для мастер-панели `3x-ui 3.13.0` (`Failover`, Авто-JSON, CAS-ротация `subId`).
- [`src/vps_bot/`](src/vps_bot/) — Telegram-бот (`aiogram 3`, SQLite + Alembic, мониторинг, бэкапы, диагностика сайтов [`deploy/diag/`](deploy/diag/)).
- [`docs/`](docs/architecture.md) — архитектура и [эксплуатация / бэкапы](docs/operations.md).

## Ручной запуск бота

Скопируйте `.env.example` → `.env` (`0600`), создайте каталоги `data` и `secrets` (UID `10001`), затем:

```bash
docker compose up -d --build
```

## Разработка и тесты (Python 3.13 / 3.14)

```bash
uv sync --frozen --python 3.13
uv run pytest tests -q
uv run pytest sally-deploy/tests -q
uv run ruff check src migrations tests deploy scripts sally-deploy
```
