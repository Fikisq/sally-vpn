#!/usr/bin/env python3
"""Sally Deploy — simplified interactive CLI for production VPS and --lab VMware testing."""

import argparse
import getpass
import json
import os
from pathlib import Path

import model

import deploy


def ask(label: str, default: str = "") -> str:
    suffix = f" [{default}]" if default else ""
    val = input(f"  {label}{suffix}: ").strip()
    return val or default


def ask_int(label: str, default: int) -> int:
    while True:
        raw = ask(label, str(default))
        try:
            return int(raw)
        except ValueError:
            print("  Введите целое число.")


def ask_yes(label: str, *, default: bool = False) -> bool:
    hint = "[Y/n]" if default else "[y/N]"
    while True:
        val = input(f"  {label} {hint}: ").strip().casefold()
        if not val:
            return default
        if val in ("y", "yes", "д", "да", "1"):
            return True
        if val in ("n", "no", "н", "нет", "0"):
            return False


def ask_password(label: str) -> str:
    while True:
        pw = getpass.getpass(f"  {label}: ").strip()
        if pw:
            return pw
        print("  Значение не может быть пустым.")


def _prompt_node(
    *,
    default_login: str,
    common_login: bool,
    common_password: str,
    index: int,
    ip: str,
) -> tuple[dict, str]:
    nid = ask("ID ноды (латиница, напр. de/nl/fi)", f"node{index}").lower()
    ssh_user = ask("Логин SSH", "root")
    ssh_port = ask_int("Порт SSH", 22)
    ssh_key = ask("Путь к SSH-ключу на мастере (пусто — вход по паролю)", "")
    domain = ask("Домен ноды")
    name = ask("Название ноды (можно с флагом)", nid.upper())
    login = default_login if common_login else ask("Логин панели ноды", default_login)
    pw = common_password or ask_password(f"Пароль панели ноды {nid}")

    while True:
        tr_choice = ask("Транспорт VLESS: 1) TCP  2) XHTTP stream-up", "1")
        if tr_choice in ("1", "2"):
            transport = "tcp" if tr_choice == "1" else "xhttp"
            break
        print("  Выберите 1 или 2.")

    hy2 = ask_yes("Установить Hysteria 2 (Игры)?", default=False)

    ports = dict(model.DEFAULT_NODE_PORTS)
    if ask_yes("Изменить конфигурацию портов ноды?", default=False):
        ports["vless"] = ask_int("Порт VLESS", ports["vless"])
        ports["caddy"] = ask_int("Внутренний HTTPS-порт Caddy", ports["caddy"])
        ports["panel"] = ask_int("Внешний HTTPS-порт панели", ports["panel"])
        if hy2:
            ports["hy2"] = ask_int("UDP-порт Hysteria 2", ports["hy2"])

    node = model.make_node(
        node_id=nid,
        ip=ip,
        domain=domain,
        name=name,
        login=login,
        ssh_user=ssh_user,
        ssh_port=ssh_port,
        ssh_key=ssh_key,
        transport=transport,
        hy2=hy2,
        ports=ports,
    )
    return node, pw


def _print_summary(plan: dict) -> None:
    m = plan["master"]
    print("\n=== Сводка плана ===")
    print(
        f"  Мастер: {m['name']} ({m['ip']}) · {m['domain']} · "
        f"порты entry={m['ports']['entry']} caddy={m['ports']['caddy']} "
        f"panel={m['ports']['panel']} sub={m['ports']['sub']} · "
        f"подписки={'да' if m['subscriptions'] else 'нет'}"
    )
    for n in plan["nodes"]:
        casc = f" · каскад {n['cascade_domain']} (:{n['cascade_port']})" if n.get("cascade_domain") else ""
        print(
            f"  Нода {n['id']}: {n['name']} ({n['ip']}) · {n['domain']} · "
            f"{n['transport'].upper()}{'+HY2' if n['hy2'] else ''} · "
            f"порты vless={n['ports']['vless']} caddy={n['ports']['caddy']} panel={n['ports']['panel']}{casc}"
        )
    bot_host = (plan.get("bot") or {}).get("host")
    print(f"  Telegram-бот: {bot_host or 'не устанавливать'}")
    if plan.get("extra_ips"):
        print(f"  Доп. доверенные IP для UFW: {', '.join(plan['extra_ips'])}")


def _detect_ssh_port() -> int:
    parts = os.environ.get("SSH_CONNECTION", "").split()
    if len(parts) >= 4 and parts[3].isdigit():
        port = int(parts[3])
        if 1 <= port <= 65535:
            return port
    return 22


def _ask_decoy_theme(label: str, default: str = "minimal") -> str:
    themes = list(model.DECOY_THEMES.items())
    default_idx = next((i for i, (k, _) in enumerate(themes, 1) if k == default), 1)
    print(f"  {label}:")
    for idx, (key, title) in enumerate(themes, 1):
        print(f"    {idx}. {key} — {title}")
    while True:
        choice = ask_int("Номер шаблона", default_idx)
        if 1 <= choice <= len(themes):
            return themes[choice - 1][0]
        print("  Выберите корректный номер.")


def run_fresh_wizard(*, lab: bool = False) -> tuple[dict, dict[str, str], dict | None]:
    print("\n=== Sally Deploy · Новая установка" + (" (--lab)" if lab else "") + " ===")
    master_ip = ask("IPv4 мастер-ноды")
    master_ssh_port = ask_int("Порт SSH мастер-ноды", _detect_ssh_port())
    master_domain = ask("Домен мастер-ноды")
    master_name = ask("Название мастер-ноды", "🇷🇺 Master")
    master_site = _ask_decoy_theme("Сайт-заглушка мастер-ноды", "minimal")
    local_bin = ask("Локальный путь к пропатченному бинарнику x-ui (Enter — скачать с GitHub)", "")
    master_sha = "" if lab else ask("SHA-256 бинарника x-ui (Enter — взять из .sha256 релиза)", "")

    # Step 1: Master ports
    mports = {
        "entry": ask_int("Порт входа (VLESS/каскады/сайт)", model.DEFAULT_MASTER_PORTS["entry"]),
        "caddy": ask_int("Внутренний HTTPS-порт Caddy", model.DEFAULT_MASTER_PORTS["caddy"]),
        "panel": ask_int("Внешний HTTPS-порт панели", model.DEFAULT_MASTER_PORTS["panel"]),
        "sub": ask_int("Локальный порт подписок", model.DEFAULT_MASTER_PORTS["sub"]),
    }

    # Step 4: Subscriptions reverse proxy + routing profile
    subscriptions = ask_yes(
        "Настроить подписку через reverse proxy и профиль «Россия — базовый» (JSON + Base64)?",
        default=True,
    )

    common_login = ask_yes("Использовать общий логин панелей?", default=True)
    master_login = ask("Логин панели мастера", "admin")
    common_pw_flag = ask_yes("Использовать общий пароль для всех панелей?", default=True)
    master_pw = ask_password("Пароль панели" if common_pw_flag else "Пароль панели мастера")
    passwords: dict[str, str] = {"master": master_pw}

    # Step 5: UFW trusted IPs
    extra_ips: list[str] = []
    if ask_yes("Добавить дополнительные доверенные IP для доступа к панелям (UFW)?", default=False):
        extra_ips = ask("Доверенные IPv4 через пробел", "").split()

    master = model.make_master(
        ip=master_ip,
        domain=master_domain,
        name=master_name,
        login=master_login,
        site=master_site,
        ssh_port=master_ssh_port,
        subscriptions=subscriptions,
        ports=mports,
    )

    # Nodes loop (Steps 2 & 3)
    nodes: list[dict] = []
    print("\n--- Зарубежные ноды ---")
    while True:
        ip = ask("IPv4 следующей ноды (Enter — закончить добавление нод)", "")
        if not ip:
            break
        node, node_pw = _prompt_node(
            default_login=master_login,
            common_login=common_login,
            common_password=master_pw if common_pw_flag else "",
            index=len(nodes) + 1,
            ip=ip,
        )
        nodes.append(node)
        passwords[node["id"]] = node_pw

    # Bot placement
    print("\n--- Telegram-бот ---")
    bot_candidates = ["master", *(n["id"] for n in nodes)]
    print("  0. Не устанавливать")
    for idx, cid in enumerate(bot_candidates, 1):
        print(f"  {idx}. {cid}")
    bot_choice = ask_int("На какой сервер поставить бота?", 0)
    bot_host = bot_candidates[bot_choice - 1] if 1 <= bot_choice <= len(bot_candidates) else None
    bot_secrets: dict | None = None
    bot_sub_base = ""
    if bot_host is not None:
        if not lab:
            bot_token = ask_password("BOT_TOKEN (Telegram)")
            while True:
                owner_id = ask_int("OWNER_ID (Telegram ID владельца)", 0)
                if owner_id > 0:
                    break
                print("  OWNER_ID должен быть положительным числом.")
            bot_secrets = {"bot_token": bot_token, "owner_id": owner_id}
        if not subscriptions:
            bot_sub_base = ask("Внешний SUBSCRIPTION_BASE (https://...)")

    # Cascades at the END of Q&A (once all nodes are known)
    if nodes and ask_yes("Настроить каскады «Запас» через мастер?", default=False):
        print("\n--- Каскады «Запас» ---")
        for node in nodes:
            if ask_yes(f"Поднять каскад для {node['name']} ({node['id']})?", default=True):
                node["cascade_domain"] = ask(f"Поддомен на мастере для {model.reserve_name(node)}")

    plan = model.normalize_plan(
        {
            "version": 2,
            "lab": lab,
            "master": master,
            "nodes": nodes,
            "extra_ips": extra_ips,
            "bot": {"host": bot_host, "subscription_base": bot_sub_base},
            "artifacts": {
                "master_binary_url": model.DEFAULT_MASTER_BINARY_URL,
                "master_binary_sha256": master_sha,
                "master_binary_path": local_bin,
            },
        },
        lab=lab,
    )
    _print_summary(plan)
    if not ask_yes("Применить план?", default=False):
        raise SystemExit("Установка отменена пользователем.")
    return plan, passwords, bot_secrets


def run_manage_menu(plan: dict) -> None:
    print("\n=== Sally Deploy · Управление инфраструктурой ===")
    print("  1. Добавить ноду")
    print("  2. Удалить одну ноду")
    print("  3. Удалить всю инфраструктуру")
    print("  0. Выход")
    choice = ask("Выберите действие", "0")

    if choice == "0":
        return

    if choice == "1":
        ip = ask("IPv4 новой ноды")
        node, node_pw = _prompt_node(
            default_login=plan["master"]["login"],
            common_login=False,
            common_password="",
            index=len(plan["nodes"]) + 1,
            ip=ip,
        )
        if ask_yes(f"Поднять каскад «Запас» для {node['name']}?", default=False):
            node["cascade_domain"] = ask(f"Поддомен на мастере для {model.reserve_name(node)}")
        deploy.add_node(plan, node, password=node_pw, auto=bool(plan.get("lab")))
        print("  ✓ Нода добавлена. Не забудьте привязать новые инбаунды к нужным клиентам в 3x-ui (и в настройках бота).")
        return

    if choice == "2":
        if not plan["nodes"]:
            print("  Нет зарубежных нод для удаления.")
            return
        for idx, n in enumerate(plan["nodes"], 1):
            bot_tag = " [БОТ]" if (plan.get("bot") or {}).get("host") == n["id"] else ""
            print(f"  {idx}. {n['id']} · {n['name']} ({n['ip']}){bot_tag}")
        sel = ask_int("Номер ноды для удаления", 0)
        if not 1 <= sel <= len(plan["nodes"]):
            return
        target = plan["nodes"][sel - 1]
        if (plan.get("bot") or {}).get("host") == target["id"]:
            print(f"  ВНИМАНИЕ: на ноде {target['id']} размещён Telegram-бот!")
            if not ask_yes("Продолжить удаление ноды с ботом?", default=False):
                return
        wipe = ask_yes(
            "Удалить 3x-ui, Caddy и правила UFW (кроме SSH) на самой ноде?",
            default=False,
        )
        deploy.remove_node(plan, target["id"], wipe_host=wipe)
        print(f"  ✓ Нода {target['id']} удалена.")
        return

    if choice == "3":
        print("  ВНИМАНИЕ: будут удалены все службы Sally (3x-ui, Caddy, HAProxy, бот, UFW кроме SSH).")
        confirm = ask("Для подтверждения введите слово DELETE", "")
        if confirm != "DELETE":
            print("  Отменено.")
            return
        deploy.uninstall(plan)
        print("  ✓ Инфраструктура удалена.")
        return

    print("  Неизвестный пункт.")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Sally Deploy (prod VPS + --lab)")
    parser.add_argument("--lab", action="store_true", help="Локальный режим VMware (tls internal)")
    parser.add_argument("--plan", type=Path, help="JSON-файл плана для неинтерактивной установки")
    parser.add_argument("--yes-lab", action="store_true", help="Автоподтверждение и автопароли (только с --lab)")
    parser.add_argument("--uninstall", action="store_true", help="Неинтерактивный снос (только с --lab --yes-lab)")
    parser.add_argument("--remove-node", type=str, help="Неинтерактивное удаление ноды (только с --lab --yes-lab)")
    parser.add_argument("--add-node", type=Path, help="JSON-файл одной ноды для добавления (только с --lab --yes-lab)")
    parser.add_argument("--wipe-host", action="store_true", help="Сносить сервисы на удаляемой ноде")
    args = parser.parse_args(argv)
    existing = deploy.STATE_DB.load_plan()
    if existing is not None and existing.get("lab") is not args.lab:
        raise SystemExit("Режим запуска не совпадает с сохранённым планом. Проверьте --lab.")

    if args.uninstall:
        if not (args.lab and args.yes_lab):
            raise SystemExit("--uninstall доступен только вместе с --lab --yes-lab")
        if not existing:
            raise SystemExit("Развёрнутая инфраструктура не найдена")
        deploy.uninstall(existing)
        return 0

    if args.remove_node:
        if not (args.lab and args.yes_lab):
            raise SystemExit("--remove-node доступен только вместе с --lab --yes-lab")
        if not existing:
            raise SystemExit("Развёрнутая инфраструктура не найдена")
        deploy.remove_node(existing, args.remove_node, wipe_host=args.wipe_host)
        return 0

    if args.add_node:
        if not (args.lab and args.yes_lab):
            raise SystemExit("--add-node доступен только вместе с --lab --yes-lab")
        if not existing:
            raise SystemExit("Развёрнутая инфраструктура не найдена")
        node = json.loads(args.add_node.read_text(encoding="utf-8"))
        deploy.add_node(existing, node, password=None, auto=True)
        return 0

    if args.plan:
        if not (args.lab and args.yes_lab):
            raise SystemExit("--plan предназначен для неинтерактивного прогона с --lab --yes-lab")
        raw = json.loads(args.plan.read_text(encoding="utf-8"))
        plan = model.normalize_plan(raw, lab=True)
        deploy.install(plan, passwords={}, bot_secrets=None, auto=True)
        return 0

    if existing is not None:
        run_manage_menu(existing)
        return 0

    plan, passwords, bot_secrets = run_fresh_wizard(lab=args.lab)
    deploy.install(plan, passwords=passwords, bot_secrets=bot_secrets, auto=False)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
