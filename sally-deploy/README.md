# Sally Deploy

Упрощённый установщик кластера **Sally VPN** на чистом Python 3 (только стандартная библиотека + OpenSSH, Debian 12/13). Запускается один раз с мастер-ноды и настраивает всю связку по SSH.

## Что настраивается

- **Мастер-нода:** пропатченная `Sally 3x-ui 3.13.0` (скачивается с GitHub Release с проверкой SHA-256 или берётся локальный бинарник поверх штатной `3x-ui 3.13.0`), `HAProxy` SNI-роутер на `:443`, `Caddy` (сайты-заглушки, reverse proxy панели и подписок, автосертификаты Let's Encrypt), профиль маршрутизации «Россия — базовый» для Авто-JSON и Base64, опциональные каскады «Запас» (`send-proxy-v2` → локальный VLESS REALITY → зарубежная нода) и профиль Автовыбора `Failover`.
- **Зарубежные ноды:** стандартная `3x-ui 3.13.0`, выбор транспорта (`1) VLESS TCP REALITY` или `2) VLESS XHTTP stream-up REALITY` с self-steal на локальный `Caddy`), опционально `Hysteria 2 (Игры)` с синхронизацией сертификатов Caddy (`sally-cert-sync`), `DoH/DoT` + перехват порта 53 в `dns_out`.
- **Безопасность и сеть:** `BBR + fq`, `systemd-timesyncd`, `fail2ban`, `UFW` (доступ к панелям только с IP серверов кластера + опциональные доверенные IP; активный SSH-порт всегда сохраняется).
- **Telegram-бот (`vps_bot` + `diag`):** опционально ставится на выбранный сервер из родительского клона `sally-vpn`, автоматически получает API-токен на мастере и запускается в Docker Compose.
- **Состояние (`SQLite`):** `/var/lib/sally-deploy/deploy.sqlite` на мастере. Повторный запуск открывает меню `sudo sally`. Сохраняйте каталог установки на мастере под управлением root.

## Сценарии приёмки управления

1. Установка выполняет каждую фазу на мастере и нодах параллельно. Следующая фаза ждёт предыдущую. Бот собирается одновременно с настройкой Xray. Ошибка любой ветки исключает запись ready.
2. Меню возвращается после действия. Сводка после установки, добавления и сброса пути показывает адреса, логины, префиксы подписок и службы без паролей и токенов.
3. Смена учётных данных требует текущий пароль каждой выбранной панели. При частичном успехе план отражает уже подтверждённые изменения.
4. Сброс пути обновляет панель, Caddy, обновление геофайлов и связь мастер → нода либо бот → мастер. При ошибке восстанавливается предыдущий путь.
5. TCP → XHTTP stream-up → TCP сохраняет ID VLESS, ключи, клиентов и HY2. Проверяются мастер и соответствующий каскад. Ошибка вызывает откат. После смены транспорта обновите подписки клиентов.
6. Перезапуск Xray или служб доступен по одной машине и по всему кластеру. Удаление всего кластера требует DELETE.
7. Только при первичной установке и повторяющихся ошибках TLS допускается один перезапуск Caddy после 20 секунд. HTTP-ошибки и стенд не запускают эту процедуру.

## Запуск на боевом сервере

```bash
git clone https://github.com/Fikisq/sally-vpn.git /opt/sally-vpn-repo
cd /opt/sally-vpn-repo
sudo python3 sally-deploy/sally.py
```

Если репозиторий с релизами временно приватный, передайте `GITHUB_TOKEN` в окружении или укажите локальный путь к пропатченному бинарнику `x-ui` в первом вопросе. Для автоматической загрузки по умолчанию опубликуйте собранный бинарник `x-ui-linux-amd64` и файл контрольной суммы `x-ui-linux-amd64.sha256` в GitHub Releases репозитория.

## Проверка на локальном стенде VMware (`--lab`)

Флаг `--lab` подменяет публичный Let's Encrypt на `tls internal` + локальный CA Caddy, а бота проверяет через `docker compose config -q` без запуска живого Telegram polling. Перед запуском соберите пропатченный бинарник `x-ui` (см. `panel/live/README.md`) и передайте его через `-SallyBinary` (или переменную окружения `SALLY_BINARY`):

```powershell
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\sally-deploy\lab\Pair.ps1 -LabDir <path-to-lab>
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\sally-deploy\lab\Publish.ps1 -LabDir <path-to-lab> -SallyBinary <path-to-x-ui-linux-amd64>
ssh -F <path-to-lab>\.work\ssh_config sally-master 'python3 -B /opt/sally-deploy/sally.py --lab --plan /opt/sally-deploy/plan.json --yes-lab'
ssh -F <path-to-lab>\.work\ssh_config sally-master 'python3 -B /opt/sally-deploy/tests/lab_smoke.py'
```

## Локальные юнит-тесты

```powershell
python -m pytest sally-deploy/tests -v
```
