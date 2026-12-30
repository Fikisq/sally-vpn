# Архитектура Sally VPN (`sally-vpn`)

> Высокоуровневая карта инфраструктуры, потоков трафика, баз данных и модулей репозитория.

---

## 1. Инфраструктура (Мастер + зарубежные ноды + SFTP-хранилище)

```mermaid
flowchart LR
    User["Клиенты (Happ / INCY / v2rayTun / Hiddify)"]

    subgraph Master["master (RU Master)"]
        HA["HAProxy :443 (SNI router)"]
        CaddyM["Caddy (сайт / подписки)"]
        XUI["Sally 3x-ui 3.13.0 (patched)"]
        XrayM["Xray (каскады Запас DE/NL/FI)"]
        XUIDB[("x-ui.db (клиенты, профили, Hosts)")]
        HA --> CaddyM
        HA --> XrayM
        CaddyM --> XUI
        XUI --- XUIDB
        XUI --> XrayM
    end

    subgraph Nodes["Европейские ноды (3x-ui 3.13.0)"]
        DE["node-de (DE) · VLESS TCP :443"]
        NL["node-nl (NL) · VLESS XHTTP :443"]
        FI["node-fi (FI) · VLESS TCP :443 + HY2 UDP :443"]
    end

    subgraph BotStack["node-fi (Docker-стек бота)"]
        Bot["sally-vpn-bot (aiogram 3)"]
        BotDB[("bot.db (TG-привязки, заявки, diag)")]
        Diag["sally-vpn-diag (Playwright + ephemeral Xray)"]
        Exp["sally-export-outbounds.path/service"]
        RT["diag-runtime/outbounds.json"]
        Bot --- BotDB
        Bot -->|"HTTP :8090 (внутри Docker)"| Diag
        Exp --> RT
        RT -.->|"read-only bind dir"| Diag
    end

    subgraph Backups["Хранилища бэкапов (AES-ZIP / age)"]
        GDrive["Google Drive (ротация 8w + 6m)"]
        HomeDeb["SFTP-хранилище Debian (ротация 8w + 6m)"]
        TGBak["Telegram (части по 45 МБ)"]
    end

    User -->|"Подписки / сайт / каскады"| HA
    User -->|"Прямой VPN-трафик"| DE
    User -->|"Прямой VPN-трафик"| NL
    User -->|"Прямой VPN-трафик"| FI
    XrayM -->|"Каскад Запас"| DE
    XrayM -->|"Каскад Запас"| NL
    XrayM -->|"Каскад Запас"| FI
    XUI <-->|"HTTPS управление узлами"| Nodes
    Bot -->|"HTTPS Bearer API"| XUI
    Bot -->|"SSH export.py"| Backups
```

---

## 2. Поток подписки, «Россия — базовый» и Failover

```mermaid
flowchart TD
    Req["Обновление подписки в клиенте"] --> Check{"Авто-JSON включён и UA = Happ / INCY / v2rayTun?"}
    Check -->|"Нет (или Hiddify / прочие)"| Raw["Штатная raw/Base64 подписка 3x-ui"]
    Check -->|"Да"| JSON["Массив Xray JSON (вшита маршрутизация Россия — базовый)"]

    JSON --> Rules["Порядок правил внутри профиля Failover"]
    Rules --> R1["1. sally-retry-in-1..N -> sally-pick-1..N (loopback-цепочка)"]
    R1 --> R2["2. BlockSites (geosite:category-ads) -> block"]
    R2 --> R3["3. ProxySites (Google, YouTube, TG, домен мастера) -> balancer"]
    R3 --> R4["4. DirectSites + DirectIp (.ru, category-ru, geoip:ru, private) -> direct"]
    R4 --> R5["5. Catch-all (tcp,udp) -> balancer"]

    R5 --> Chain["Цепочка Failover (burstObservatory 10s / 3s / sampling 2)"]
    Chain --> P1["Primary 1..3: DE / NL / FI (детерминированный сдвиг по clientId)"]
    P1 -->|"Все 3 недоступны"| P4["Primary 4: Hysteria2 (всегда в конце Primary)"]
    P4 -->|"Недоступен"| Res["Reserve 5..7: Запас DE -> Запас NL -> Запас FI"]
    Res -->|"Все 7 недоступны"| Stop["sally-stop (blackhole, без утечки в direct)"]
```

---

## 3. Контур Telegram-бота, одобрения заявок и диагностики

```mermaid
sequenceDiagram
    actor U as Пользователь
    actor O as Владелец
    participant B as sally-vpn-bot
    participant P as 3x-ui Master API
    participant D as sally-vpn-diag
    participant DS as DeepSeek API

    Note over U,P: Регистрация (только через общую ссылку и одобрение)
    U->>B: /start (общая ссылка бота)
    B->>O: Карточка заявки (join_requests)
    O->>B: Одобрить (новый клиент или привязка существующего)
    B->>P: clients/add или clients/get (+ дефолтный Автовыбор/Авто-JSON)
    B->>U: Подписка + QR + меню 2x2

    Note over U,DS: Диагностика «Починить сайт» (до 5/сутки)
    U->>B: Локация + URL + жалоба
    B->>D: POST /check (1 проверка за раз, anti-SSRF)
    D->>D: Ephemeral Xray + Playwright
    D-->>B: JSON-отчёт (статусы, блокировки, домены, CSP)
    B->>DS: Триаж JSON (опционально, если задан ключ)
    DS-->>B: Диагноз + домены для маршрутизации
    B->>O: Карточка диагностики + кнопка «Сообщить пользователю»
```

---

## 4. Карта данных и репозитория

### Где хранятся критические данные

| Хранилище / файл | Сервер | За что отвечает | В бэкапе |
| --- | --- | --- | --- |
| `x-ui.db` (мастер) | `master` | Клиенты (UUID, `subId`), инбаунды, Hosts, `sally_profiles`, `sally_preferences`, `subJsonRoutingRules` | Да (`master.list`) |
| `bot.db` | хост бота (`node-fi`) | Привязки TG ↔ email (`users`), заявки (`join_requests`), диагностика (`diag_requests`), ротации (`subscription_rotations`), бэкапы (`deliveries`) | Да (`node-bot.list`) |
| `x-ui.db` (ноды) | зарубежные ноды | Локальные инбаунды, REALITY-ключи, кастомные outbound-правила | Да (`node-eu.list`) |
| `Caddyfile`, `haproxy.cfg`, TLS | `master` + ноды | Маршрутизация SNI, self-steal, заглушки/подписки, сертификаты | Да |
| Ключ `owner.agekey` / пароль ZIP | Локально у владельца | Расшифровка бэкапов через `python -m vps_bot.cli restore` | Офлайн (никогда на VPS) |

### Карта модулей репозитория

| Путь | Назначение |
| --- | --- |
| `src/vps_bot/bot.py` | Роутер Telegram-бота (`aiogram 3`), экраны, рассылки, заявки, диагностика, ротация |
| `src/vps_bot/management.py` | Карточки клиентов (`Cards`), `ConfirmStore`, безопасная ротация `rotate_client_sub_id()` |
| `src/vps_bot/access.py` | Авторизация, одобрение/отклонение `join_requests`, сверка незавершённых ротаций |
| `src/vps_bot/panel.py` | Асинхронный HTTP-клиент к API 3x-ui (клиенты, онлайн, Sally-профили, ротация) |
| `src/vps_bot/backup.py` | Сбор архивов по SSH (`export.py`), упаковка `.age`/`.zip`, доставка и ротация |
| `src/vps_bot/monitor.py` | Опрос нод 3x-ui, проверка сроков TLS-сертификатов, алерты владельцу |
| `src/vps_bot/site_diag.py` | Anti-SSRF, парсинг доменов/CSP, сборка конфига ephemeral Xray, клиент DeepSeek |
| `src/vps_bot/cli.py` | Локальные утилиты владельца (`age-keygen`, `google-auth`, `restore` для `.age` и `.zip`) |
| `deploy/diag/` | Изолированный контейнер `diag` (Playwright + ephemeral Xray) и экспортёр `outbounds.json` |
| `deploy/manifests/` | Шаблоны списков резервного копирования для мастера, нод и хоста бота |
| `panel/live/3x-ui.patch` | Патч поверх `3x-ui v3.13.0` (Sally Автовыбор, Failover, Авто-JSON, CAS-ротация) |
| `sally-deploy/` | Автоматический установщик инфраструктуры (`prod` VPS + `--lab` VMware) |

---

## 5. Инварианты и известные грабли

1. **Единый источник правды:** настройки подписок, Автовыбора и Авто-JSON хранятся только в `3x-ui` мастера, в `bot.db` они не дублируются.
2. **Порядок деплоя:** при обновлении API-контрактов (например, `clients/sally-rotate-sub-id`) сначала обновляется `3x-ui` на мастере, и только затем `sally-vpn-bot`.
3. **Изоляция диагностики:** `sally-vpn-diag` никогда не трогает боевой `xray-linux-amd64` и не публикует порты наружу; для атомарного обновления `outbounds.json` монтируется **каталог** `./diag-runtime:/run/diag:ro`, а не одиночный файл.
4. **3x-ui 3.13.0 `inbound_push_guard`:** master-push отклоняет новые loopback `realitySettings.target` (`127.0.0.1:...`) — инбаунды ноды создаются локально на ноде и подтягиваются мастером.
5. **Сохранение дизайна 3x-ui:** все правки панели живут в `panel/live/3x-ui.patch`.


## 6. Управление через Sally Deploy

Команда `sudo sally` запускает `sally-deploy/sally.py` из каталога установки на мастере. Меню берёт последний план со статусом `ready` из `/var/lib/sally-deploy/deploy.sqlite`. Пароли панелей в плане не хранятся.

- Установка ждёт завершения каждой общей фазы (пакеты, система, панели, HTTPS). После настройки подписок сборка бота идёт параллельно с настройкой Xray. Обе ветки должны завершиться до отметки `ready`.
- Шаблон Xray читается через `POST xray/` и отправляется формой в `POST xray/update`. При смене транспорта мастер ожидает обновления инбаунда и flow клиентов, затем обновляет соответствующий каскад. Только после этого сохраняется план.
- Сброс пути обновляет локальный маркер панели и скрипт геофайлов. Для ноды обновляется адрес в реестре мастера, для мастера — Caddy и URL панели в окружении бота. При ошибке пути или транспорта выполняется попытка отката. При потере SSH или аварийном завершении процесса требуется ручная сверка состояния.
- Перед удалением Sally проверяет SSH на нужных нодах. В последней записи `runs` этап `remove` сохраняет исходный план, `cleanup` оставляет только удалённую очистку, а `uninstall` хранит план с оставшимися нодами. После прерывания меню предлагает продолжить с сохранённого этапа. Схема SQLite не меняется.
- Внешняя нода хранит имена токенов и ID подтверждённой регистрации. При повторном запуске мастер проверяет связь и завершает отзыв старых токенов. Если ответ о регистрации потерян, прежние токены сохраняются до первого успешного подтверждения или отсоединения. Значения токенов в журнал Sally не попадают.
- При отсоединении без сноса панели мастер сохраняет назначения в таблице `assignments` той же транзакцией, что и первый этап `remove`. Снимок привязан к ID, домену и IP ноды. Повтор удаления не заменяет его частичным списком. Таблица создаётся и для существующих баз.
