#!/usr/bin/env python3
"""Sally Deploy — simplified interactive CLI for production VPS and --lab VMware testing."""

import argparse
import getpass
import json
import os
import shlex
from pathlib import Path

import guest
import model

import deploy


def ask(label: str, default: str = "") -> str:
    suffix = f" (default {default})" if default else ""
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
    hint = "(y/n, default y)" if default else "(y/n, default n)"
    while True:
        val = input(f"  {label} {hint}: ").strip().casefold()
        if not val:
            return default
        if val in ("y", "yes", "1"):
            return True
        if val in ("n", "no", "0"):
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
    name = ip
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


def _prompt_existing_node(*, index: int, ip: str) -> tuple[dict, str]:
    nid = ask("ID ноды (латиница, напр. de/nl/fi)", f"node{index}").lower()
    ssh_user = ask("Логин SSH", "root")
    ssh_port = ask_int("Порт SSH", 22)
    ssh_key = ask("Путь к SSH-ключу на мастере (пусто — вход по паролю)", "")
    domain = ask("Домен ноды")
    panel_port = ask_int("Внешний HTTPS-порт панели ноды", model.DEFAULT_NODE_PORTS["panel"])
    node = model.make_node(
        node_id=nid,
        ip=ip,
        domain=domain,
        name=ip,
        ssh_user=ssh_user,
        ssh_port=ssh_port,
        ssh_key=ssh_key,
        ports={"panel": panel_port},
        mode="existing",
    )
    return node, ""


def _prompt_node_choice(
    *,
    default_login: str,
    common_login: bool,
    common_password: str,
    index: int,
    ip: str,
) -> tuple[dict, str]:
    while True:
        mode_choice = ask("Режим ноды: 1) Установить с нуля  2) Подключить существующую 3x-ui", "1")
        if mode_choice == "1":
            return _prompt_node(
                default_login=default_login,
                common_login=common_login,
                common_password=common_password,
                index=index,
                ip=ip,
            )
        if mode_choice == "2":
            return _prompt_existing_node(index=index, ip=ip)
        print("  Выберите 1 или 2.")


def _print_summary(plan: dict) -> None:
    m = plan["master"]
    print("\n=== Сводка плана ===")
    print(
        f"  Мастер: {m['name']} ({m['ip']}, ssh={m['ssh_port']}) · {m['domain']} · "
        f"порты inbound={m['ports']['entry']} caddy={m['ports']['caddy']} "
        f"panel={m['ports']['panel']} sub={m['ports']['sub']} · "
        f"подписки={'да' if m['subscriptions'] else 'нет'}"
    )
    for n in plan["nodes"]:
        if model.is_existing_node(n):
            print(
                f"  Нода {n['id']} [существующая 3x-ui]: {n['name']} ({n['ip']}) · "
                f"{n['domain']}:{n['ports']['panel']} (бережное подключение)"
            )
            continue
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
    try:
        out = guest.run("sshd", "-T", check=False)
        for line in out.splitlines():
            if line.startswith("port "):
                port = int(line.split()[1])
                if 1 <= port <= 65535:
                    return port
    except (OSError, ValueError):
        pass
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
    master_ssh_port = _detect_ssh_port()
    master_domain = ask("Домен мастер-ноды")
    master_name = "🇷🇺 Master"
    master_site = _ask_decoy_theme("Сайт-заглушка мастер-ноды", "minimal")
    local_bin = ask("Локальный путь к пропатченному бинарнику x-ui (Enter — скачать с GitHub)", "")
    master_sha = "" if lab else ask("SHA-256 бинарника x-ui (Enter — взять из .sha256 релиза)", "")

    # Step 1: Master ports
    mports = {
        "entry": ask_int("Порт inbound (VLESS/каскады/сайт)", model.DEFAULT_MASTER_PORTS["entry"]),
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
    while ask_yes(
        "Добавить зарубежную ноду?" if not nodes else "Добавить ещё одну зарубежную ноду?",
        default=False,
    ):
        ip = ask("IPv4 ноды")
        if not ip:
            continue
        node, node_pw = _prompt_node_choice(
            default_login=master_login,
            common_login=common_login,
            common_password=master_pw if common_pw_flag else "",
            index=len(nodes) + 1,
            ip=ip,
        )
        nodes.append(node)
        if node_pw:
            passwords[node["id"]] = node_pw

    # Bot placement
    print("\n--- Telegram-бот ---")
    bot_candidates = ["master", *(n["id"] for n in nodes if not model.is_existing_node(n))]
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
    managed_nodes = [n for n in nodes if not model.is_existing_node(n)]
    if managed_nodes and ask_yes("Настроить каскады «Запас» через мастер?", default=False):
        print("\n--- Каскады «Запас» ---")
        for node in managed_nodes:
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


SHORTCUT = Path("/usr/local/bin/sally")
SHORTCUT_MARKER = "# managed by sally-deploy"


def shortcut(lab, *, remove=False):
    script = shlex.quote(str(Path(__file__).resolve()))
    body = f'#!/bin/sh\n{SHORTCUT_MARKER}\nexec /usr/bin/python3 -B {script}{" --lab" if lab else ""} "$@"\n'
    if SHORTCUT.is_symlink():
        print(f"  {SHORTCUT} занят. Запускайте sally.py вручную.")
        return
    if SHORTCUT.exists():
        existing = SHORTCUT.read_bytes()
        if existing != body.encode() and SHORTCUT_MARKER.encode() not in existing:
            print(f"  {SHORTCUT} занят. Запускайте sally.py вручную.")
            return
    if remove:
        SHORTCUT.unlink(missing_ok=True)
    else:
        guest.save(SHORTCUT, body, 0o755)


def show_status(plan):
    master = plan["master"]
    lab = plan["lab"]
    for host in [master, *plan["nodes"]]:
        if model.is_existing_node(host):
            url = model.public_url(host["domain"], host["ports"]["panel"], host.get("panel_base_path") or "/")
            print(f"  {host['id']} · {url} · [существующая 3x-ui]")
            continue
        try:
            with deploy.connections([host], lab=lab):
                info = deploy.call(host, "status", lab=lab, has_bot=plan["bot"]["host"] == host["id"])
            url = model.public_url(host["domain"], host["ports"]["panel"], info["path"])
            print(f"  {host['id']} · {url} · {host['login']} · {host.get('transport', 'мастер')}")
            print("    " + " · ".join(f"{key}={value}" for key, value in info["services"].items()))
        except (RuntimeError, OSError, ValueError) as exc:
            print(f"  {host['id']} · статус недоступен ({type(exc).__name__})")
    if master["subscriptions"]:
        for key in ("sub_path", "sub_json_path"):
            print(f"  Подписки · {model.public_url(master['domain'], master['ports']['entry'], master[key])}")


def select_hosts(plan, *, nodes_only=False, multiple=False, managed_only=False):
    hosts = [n for n in plan["nodes"] if not (managed_only and model.is_existing_node(n))]
    if not nodes_only:
        hosts.insert(0, plan["master"])
    if not hosts:
        print("  Нет доступных нод.")
        return []
    for i, h in enumerate(hosts, 1):
        suffix = " [БОТ]" if plan["bot"]["host"] == h["id"] else ""
        if model.is_existing_node(h):
            suffix += " [существующая 3x-ui]"
        print(f"  {i}. {h['name']} ({h['id']}){suffix}")
    if multiple:
        print(f"  {len(hosts)+1}. Все")
    num = ask_int("Выберите сервер (0 — назад)", 0)
    if multiple and num == len(hosts)+1:
        return hosts
    return [hosts[num-1]] if 1 <= num <= len(hosts) else []


def add_interactive(plan):
    ip = ask("IPv4 новой ноды")
    node, node_pw = _prompt_node_choice(
        default_login=plan["master"]["login"],
        common_login=False,
        common_password="",
        index=len(plan["nodes"]) + 1,
        ip=ip,
    )
    if not model.is_existing_node(node) and ask_yes(f"Поднять каскад «Запас» для {node['name']}?", default=False):
        node["cascade_domain"] = ask(f"Поддомен на мастере для {model.reserve_name(node)}")
    return deploy.add_node(plan, node, password=node_pw, auto=plan["lab"])


def current_credentials(host):
    old_login = ask(f"Текущий логин {host['id']}", host["login"])
    old = ask_password(f"Текущий пароль {host['id']}")
    return old_login, old, getpass.getpass("  Код 2FA (Enter, если отключена): ").strip()


LOCAL_UNINSTALL = (
    "Удалить только мастер и локальный план без SSH? На оставшихся нодах "
    "службы, токены и правила UFW придётся удалить вручную."
)


def run_manage_menu(plan: dict) -> None:
    while True:
        checkpoint = deploy.STATE_DB.pending_removal()
        if checkpoint:
            step, saved = checkpoint
            label = "всей инфраструктуры" if step == "uninstall" else "ноды " + step.split(":")[1]
            print(f"Не завершено удаление {label}. Проверьте доступ по SSH.")
            action = ask("1 — продолжить по SSH, 2 — завершить только на мастере (принудительно), 0 — выход", "0")
            if action not in ("1", "2"):
                return
            force_local = action == "2"
            if force_local and not ask_yes(
                LOCAL_UNINSTALL if step == "uninstall" else
                "Токены sally-node-sync-* и правило UFW на недоступной ноде останутся — удалите их вручную, если сервер жив. Продолжить?",
                default=False,
            ):
                return
            try:
                if step == "uninstall":
                    deploy.uninstall(saved, force_local=force_local)
                    shortcut(saved["lab"], remove=True)
                else:
                    _, nid, wipe = step.split(":")
                    deploy.remove_node(saved, nid, wipe_host=wipe == "1", force_local=force_local)
                print("Удаление завершено.")
            except (ValueError, RuntimeError, OSError) as exc:
                print(f"Ошибка · {exc}")
            return
        print("""
=== Sally VPN ===
  1. Настройки, ссылки и статус
  2. Сменить логин / пароль
  3. Сбросить Web Base Path
  4. Сменить транспорт ноды (TCP ↔ XHTTP)
  5. Добавить ноду
  6. Удалить одну ноду
  7. Перезапустить службы / Xray
  8. Удалить всю инфраструктуру
  0. Выход""")
        choice = ask("Выберите действие", "0")
        try:
            if choice == "0":
                return
            if choice == "1":
                show_status(plan)
                continue
            if choice == "8":
                if any(model.is_existing_node(n) for n in plan["nodes"]):
                    print("  Будут удалены панели, бот и службы Sally на управляемых серверах (внешние панели 3x-ui не трогаются).")
                else:
                    print("  Будут удалены панели, бот и службы Sally на всех серверах.")
                if ask("Для подтверждения введите DELETE") == "DELETE":
                    try:
                        deploy.uninstall(plan)
                    except (ValueError, RuntimeError, OSError) as exc:
                        print(f"  Ошибка · {exc}")
                        if not ask_yes(LOCAL_UNINSTALL, default=False):
                            continue
                        deploy.uninstall(plan, force_local=True)
                    shortcut(plan["lab"], remove=True)
                    return
                continue
            if choice == "5":
                plan = add_interactive(plan)
                print("  Назначьте новые inbound-ы клиентам в панели.")
                show_status(plan)
                continue
            if choice not in ("2", "3", "4", "6", "7"):
                continue
            hosts = select_hosts(
                plan,
                nodes_only=choice in ("4", "6"),
                multiple=choice in ("2", "7"),
                managed_only=choice in ("2", "3", "4", "7"),
            )
            if not hosts:
                continue
            host = hosts[0]
            if choice == "2":
                login = ask("Новый логин (Enter — оставить)")
                pw = getpass.getpass("  Новый пароль (Enter — оставить): ").strip()
                if pw and pw != ask_password("Повторите пароль"):
                    print("  Пароли не совпали.")
                elif pw or login:
                    deploy.update_panel_credentials(plan, hosts, login, pw, current_credentials)
            elif choice == "3" and ask_yes("Сменить путь и перезапустить панель?"):
                deploy.reset_path(plan, host)
                show_status(plan)
            elif choice == "4":
                transport = "tcp" if host["transport"] == "xhttp" else "xhttp"
                if ask_yes(f"Переключить на {transport.upper()}? Клиентам потребуется обновить подписку"):
                    deploy.switch_node_transport(plan, host, transport)
                    print("  Транспорт обновлён.")
            elif choice == "6":
                if plan["bot"]["host"] == host["id"] and not ask_yes("Удалить ноду с ботом?"):
                    continue
                if model.is_existing_node(host):
                    wipe = ask_yes("Токены Sally будут отозваны по SSH. Удалить и правило UFW, созданное Sally?")
                else:
                    wipe = ask_yes("Удалить службы Sally на самой ноде?")
                if ask_yes(f"Подтвердить удаление {host['id']}?"):
                    try:
                        plan = deploy.remove_node(plan, host["id"], wipe_host=wipe)
                    except (ValueError, RuntimeError, OSError) as exc:
                        print(f"  Ошибка · {exc}")
                        prompt = (
                            "Удалить ноду только с мастера без SSH? (Токен sally-node-sync-* и правило UFW на ноде останутся)"
                            if model.is_existing_node(host)
                            else "Удалить ноду только с мастера без SSH? (Службы Sally на самой ноде останутся)"
                        )
                        if (wipe or model.is_existing_node(host)) and ask_yes(prompt, default=False):
                            plan = deploy.remove_node(plan, host["id"], wipe_host=False, force_local=True)
            elif choice == "7":
                mode = ask("1 — Xray, 2 — все службы Sally, 0 — назад", "0")
                if mode in ("1", "2"):
                    with deploy.connections(hosts, lab=plan["lab"]):
                        for h in hosts:
                            deploy.call(h, "restart", xray=mode == "1", lab=plan["lab"],
                                        has_bot=plan["bot"]["host"] == h["id"])
                            print(f"  {h['id']} · перезапущено")
        except (ValueError, RuntimeError, OSError) as exc:
            print(f"  Ошибка · {exc}")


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

    if (args.add_node or args.plan) and deploy.STATE_DB.pending_removal():
        raise SystemExit("Сначала завершите начатое удаление через меню Sally.")

    if args.uninstall:
        if not (args.lab and args.yes_lab):
            raise SystemExit("--uninstall доступен только вместе с --lab --yes-lab")
        if not existing:
            raise SystemExit("Развёрнутая инфраструктура не найдена")
        deploy.uninstall(existing)
        shortcut(args.lab, remove=True)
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
        show_status(deploy.add_node(existing, node, password=None, auto=True))
        return 0

    if args.plan:
        if not (args.lab and args.yes_lab):
            raise SystemExit("--plan предназначен для неинтерактивного прогона с --lab --yes-lab")
        raw = json.loads(args.plan.read_text(encoding="utf-8"))
        plan = model.normalize_plan(raw, lab=True)
        installed = deploy.install(plan, passwords={}, bot_secrets=None, auto=True)
        shortcut(args.lab)
        show_status(installed)
        return 0

    if existing is not None:
        shortcut(args.lab)
        run_manage_menu(existing)
        return 0

    plan, passwords, bot_secrets = run_fresh_wizard(lab=args.lab)
    installed = deploy.install(plan, passwords=passwords, bot_secrets=bot_secrets, auto=False)
    shortcut(args.lab)
    show_status(installed)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
