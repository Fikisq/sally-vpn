# Резервирование, настройка и эксплуатация Sally VPN

Резервирование выключено до задания `BACKUP_CONFIG`. Все локальные утилиты выполняются на компьютере владельца (`python -m vps_bot.cli`): приватный ключ `age` и пароль Google никогда не передаются боту или на VPS.

---

## 1. Генерация ключей `age` (на компьютере владельца)

```sh
python -m vps_bot.cli age-keygen --out ./owner.agekey
python -m vps_bot.cli age-verify age1...
```

- Файл `owner.agekey` храните офлайн в надёжном месте (с резервной копией). **Никогда** не копируйте его на VPS и не добавляйте в Git.
- Публичный ключ (`age1...`) впишите в поле `recipient` файла `secrets/backup.toml`.

---

## 2. Настройка Google Drive OAuth (на компьютере владельца)

1. В Google Cloud Console создайте OAuth 2.0 Client ID типа **Desktop app** (включите Google Drive API) и скачайте JSON клиента (`client_secret.json`).
2. Выполните локальную авторизацию через браузер (loopback + PKCE):
   ```sh
   python -m vps_bot.cli google-auth --client-secrets client_secret.json --out secrets/google-user.json
   ```
3. Проверьте доступность целевой папки Google Drive (ID папки берётся из её URL `drive.google.com/drive/folders/<FOLDER_ID>`):
   ```sh
   python -m vps_bot.cli drive-check --oauth secrets/google-user.json --folder <FOLDER_ID>
   ```

---

## 3. Подготовка экспортёра и манифестов на VPS

В каталоге `deploy/manifests/` подготовлены шаблоны списков резервирования:
- `deploy/manifests/master.list` — мастер-нода (`x-ui.db`, `haproxy.cfg`, Caddy, сертификаты, UFW, fail2ban, sysctl, скрипты);
- `deploy/manifests/node-eu.list` — типовая зарубежная нода (`x-ui.db`, Caddy, сертификаты, UFW, fail2ban);
- `deploy/manifests/node-bot.list` — нода с установленным `sally-vpn-bot` и `diag` (`x-ui.db`, `bot.db`, `.env`, конфиги бота).

### Установка на каждый VPS
1. Скопируйте `deploy/export.py` в `/usr/local/sbin/personal-bot-export.py` (`chmod 755`, владелец `root:root`).
2. Скопируйте подходящий манифест из `deploy/manifests/` в `/etc/personal-bot-backup.list` (`chmod 644`, владелец `root:root`) и при необходимости адаптируйте пути.
3. Поддерживаемые директивы `deploy/export.py`:
   - `sqlite /абсолютный/путь.db` — онлайн-снимок через SQLite Backup API с жёстким дедлайном без остановки `x-ui` + `PRAGMA quick_check`, с сохранением исходных прав, владельца и `mtime`;
   - `file /абсолютный/путь` — обязательный файл (симлинки вроде `/etc/letsencrypt/live/...` разыменовываются с сохранением логического пути);
   - `optional_file /абсолютный/путь` — необязательный файл (пропускается, если отсутствует);
   - `dir /абсолютный/каталог` — рекурсивное добавление файлов с автоматическим исключением кэшей, логов, временных файлов, `.lock` и `.mp4`;
   - `tree /абсолютный/каталог` — все обычные файлы и подкаталоги, включая пустые, без фильтра по расширениям. Укажите эту директиву перед охватывающим её `dir`.
4. Настройте отдельный SSH-ключ с ограничением `command="/usr/bin/python3 /usr/local/sbin/personal-bot-export.py",no-port-forwarding,no-X11-forwarding,no-agent-forwarding,no-pty`.
5. На SFTP-хранилище выделите отдельный каталог с правами чтения, записи, переименования и удаления только внутри него.
6. Заполните `secrets/backup.toml` по шаблону `deploy/backup.example.toml` и `secrets/known_hosts`.

---

## 4. Гарантии доставки, ротация и отказоустойчивость

- Серверы обрабатываются в порядке списка `hosts`.
- Поддерживаются AES-256 ZIP (`zip_password`) и потоковое шифрование `age`; контроль SHA-256 на Google Drive (битый файл удаляется в корзину) и на SFTP (загрузка в `.part`, проверка SHA-256, атомарное переименование; при потере ответа или падении после `rename` доставка подтверждается по SHA-256 готового архива при следующем старте/запуске).
- Telegram-архивы автоматически режутся на части по 45 МБ с общим `SHA256` в подписи.
- **Ротация (Google Drive и SFTP):** хранятся последние **8 еженедельных + 6 ежемесячных** успешных копий на каждый хост. Единственная оставшаяся копия никогда не удаляется.
- **Ручной запуск:** в меню владельца `📦 Бэкапы → ▶️ Запустить бэкап сейчас` с подтверждением; выполняется в фоне без блокировки бота.

---

## 5. Проверка целостности и восстановление (локально)

```sh
python -m vps_bot.cli restore \
  --input ./sally-vpn-20261227-040000.tar.gz.age \
  --key ./owner.agekey \
  --dest ./restore-test \
  --sha256 <SHA256_ИЗ_ОТЧЁТА>
```

Для AES-ZIP укажите базовое имя с расширением `.zip`, даже если архив был разделён на части. Уберите `--key` — утилита сама запросит пароль скрыто в терминале.

Утилита автоматически:
1. Собирает многотомные части `.0001`, `.0002`, … (если архив пришёл из Telegram).
2. Проверяет `SHA-256` шифротекста.
3. Расшифровывает архив ключом `age` или введённым паролем ZIP.
4. Безопасно распаковывает файлы во временный каталог рядом с назначением (с защитой от path traversal).
5. Выполняет `PRAGMA integrity_check` для каждого `.db` файла внутри архива.

---

## 6. Обновление и откат контейнера

Обновляйте модифицированную 3x-ui на мастере **перед** обновлением бота.

Если на хосте бота включена диагностика сайтов, установите `deploy/diag/sally-export-outbounds.{py,service,path}`, выполните `systemctl daemon-reload` и `systemctl start sally-export-outbounds.service`. Перед пересозданием контейнера проверьте наличие `diag-runtime/outbounds.json` в каталоге Compose (`/opt/sally-vpn`).

### Обновление
```sh
docker compose stop bot
sqlite3 data/bot.db ".backup 'data/bot.db.pre-update'"
git pull --ff-only
docker compose up -d --build
docker compose logs --tail=50 bot
```

### Откат на предыдущую версию
```sh
docker compose stop bot
git checkout <предыдущий_коммит>
cp data/bot.db.pre-update data/bot.db
docker compose up -d --build
```

> Не выполняйте `alembic downgrade` первой миграции (`001`) на рабочей базе — она удаляет таблицы бота.
