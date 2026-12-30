# Sally Deploy

Установщик и CLI-управление кластером Sally VPN (Python 3 stdlib + OpenSSH, Debian 12/13). Запускается с мастер-ноды.

## Установка

```bash
bash <(curl -Ls https://raw.githubusercontent.com/Fikisq/sally-vpn/main/install.sh)
```

После установки открывается меню управления через `sudo sally`:
1. Настройки, ссылки и статус
2. Сменить логин / пароль
3. Сбросить Web Base Path
4. Сменить транспорт ноды (`TCP ↔ XHTTP`)
5. Добавить ноду
6. Удалить одну ноду
7. Перезапустить службы / Xray
8. Удалить всю инфраструктуру

## Что настраивается

- **Мастер:** пропатченная `Sally 3x-ui 3.13.0` (скачивается из GitHub Releases с проверкой SHA-256 или берётся локальный бинарник), `HAProxy` на `:443`, `Caddy` (заглушка, reverse proxy панели и подписок, Let's Encrypt), маршрутизация «Россия — базовый», опциональные каскады и `Автовыбор (Failover)`.
- **Ноды:** штатная `3x-ui 3.13.0`, `VLESS TCP` или `XHTTP stream-up` REALITY, опционально `Hysteria 2` с `sally-cert-sync`, `DoH/DoT` + `dns_out` на 53 порт.
- **Общее:** `BBR + fq`, `fail2ban`, `UFW` (панели открыты только кластеру и доверенным IP), состояние в `/var/lib/sally-deploy/deploy.sqlite`, опциональный деплой бота (`Docker Compose`).

## Проверка на VMware (`--lab`)

```powershell
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\sally-deploy\lab\Pair.ps1 -LabDir <path-to-lab>
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\sally-deploy\lab\Publish.ps1 -LabDir <path-to-lab> -SallyBinary <path-to-x-ui-linux-amd64>
ssh -F <path-to-lab>\.work\ssh_config sally-master 'python3 -B /opt/sally-deploy/sally.py --lab --plan /opt/sally-deploy/plan.json --yes-lab'
ssh -F <path-to-lab>\.work\ssh_config sally-master 'python3 -B /opt/sally-deploy/tests/lab_smoke.py'
```

## Тесты

```bash
pytest sally-deploy/tests -q
```
