"""Single-host executor for Sally Deploy (runs locally on master and via SSH on nodes)."""

import base64
import hashlib
import io
import ipaddress
import json
import os
import re
import secrets
import shutil
import sqlite3
import ssl
import subprocess
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from contextlib import closing
from pathlib import Path

import templates

STATE = Path("/var/lib/sally-deploy")
CACHE = Path("/var/cache/sally-deploy")
PANEL = Path("/usr/local/x-ui")
ETC_XUI = Path("/etc/x-ui")
SYSTEMD_DIR = Path("/etc/systemd/system")
BOT_DIR = Path("/opt/sally-vpn")
WWW_ROOT = Path("/var/www/sally")
CA_LOCAL = Path("/var/lib/caddy/.local/share/caddy/pki/authorities/local/root.crt")
ARCHIVE_SHA = "7aa3b6126dc28e72605965e239cdb18fff87d065f555ac634694713b74ce3086"


def run(*args, check=True, timeout=90, cwd=None):
    kwargs = {
        "stdin": subprocess.DEVNULL,
        "capture_output": True,
        "encoding": "utf8",
        "errors": "replace",
        "timeout": timeout,
        "cwd": cwd,
        "env": {**os.environ, "LC_ALL": "C.UTF-8", "DEBIAN_FRONTEND": "noninteractive"},
    }
    if os.name == "posix":
        kwargs["umask"] = 0o022
    p = subprocess.run(args, check=False, **kwargs)
    if check and p.returncode:
        detail = ""
        if args[0] in ("apt-get", "caddy", "haproxy", "sysctl", "ufw", "systemctl", "modprobe", "docker"):
            detail = " ".join(p.stderr.split())[-380:]
        raise RuntimeError(f"{args[0]} ({p.returncode}) {detail}".strip())
    return p.stdout.strip()


def save(path, text, mode=0o600):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_relative_to(Path("/var/www/sally")):
        Path("/var/www/sally").chmod(0o755)
        path.parent.chmod(0o755)
    data = text.encode("utf-8") if isinstance(text, str) else text
    if path.exists() and path.read_bytes() == data:
        if os.name == "posix":
            os.chmod(path, mode)
        return False
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as tmp:
        tmp.write(data)
        if hasattr(os, "fchmod"):
            os.fchmod(tmp.fileno(), mode)
    os.replace(tmp.name, path)
    return True


def _rm_tree(path):
    p = Path(path)
    if p.is_dir() and not p.is_symlink():
        shutil.rmtree(p, ignore_errors=True)
    else:
        p.unlink(missing_ok=True)


def digest(path) -> str:
    with open(path, "rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def _web_base_path() -> str:
    marker = STATE / "web_base_path"
    raw = marker.read_text(encoding="utf-8").strip() if marker.is_file() else "/"
    return "/" + raw.strip("/") + "/" if raw.strip("/") else "/"


def api(endpoint: str, data=None, *, method: str | None = None):
    token = (STATE / "admin.token").read_text(encoding="utf-8").strip()
    base = _web_base_path()
    url = f"http://127.0.0.1:{templates.INTERNAL_PANEL_PORT}{base}panel/api/{endpoint.lstrip('/')}"
    payload = json.dumps(data).encode("utf-8") if data is not None else None
    form = endpoint == "xray/update"
    if form:
        payload = urllib.parse.urlencode(data).encode()
    req = urllib.request.Request(
        url,
        data=payload,
        method=method or ("POST" if payload is not None else "GET"),
        headers={"Content-Type": "application/x-www-form-urlencoded" if form else "application/json", "Authorization": "Bearer " + token},
    )
    with urllib.request.urlopen(req, timeout=35) as r:
        result = json.load(r)
    if not isinstance(result, dict) or not result.get("success"):
        msg = result.get("msg") if isinstance(result, dict) else ""
        raise RuntimeError(f"3x-ui отклонил запрос {endpoint}: {msg}".strip())
    return result.get("obj")


def wait_panel():
    for _ in range(45):
        try:
            return api("nodes/list")
        except (OSError, ValueError, RuntimeError):
            time.sleep(1)
    raise RuntimeError("API 3x-ui не ответил")


def check_host(host: dict, *, lab: bool = False) -> str:
    if os.name == "posix" and os.geteuid() != 0:
        raise RuntimeError("Требуются права root")
    if os.name == "posix" and os.uname().machine != "x86_64":
        raise RuntimeError("Поддерживается только архитектура x86_64")
    if lab and run("systemd-detect-virt", check=False) != "vmware":
        raise RuntimeError("Режим --lab рассчитан на ВМ VMware")
    ver = Path("/etc/debian_version").read_text(encoding="utf-8").strip()
    os_release = Path("/etc/os-release").read_text(encoding="utf-8").splitlines()
    if ver.split(".")[0] not in ("12", "13") or "ID=debian" not in os_release:
        raise RuntimeError("Требуется Debian 12 или 13")
    addrs = json.loads(run("ip", "-j", "-4", "addr"))
    local_ips = {a["local"] for dev in addrs for a in dev.get("addr_info", [])}
    if host["ip"] not in local_ips:
        raise RuntimeError(f"Локальный IP сервера не содержит {host['ip']}")
    return ver


def inspect_host(host: dict, *, lab: bool = False, has_bot: bool = False) -> dict:
    ver = check_host(host, lab=lab)
    owned = (STATE / "owner").is_file() and (STATE / "owner").read_text(encoding="utf-8").strip() == host["id"]
    conflicts = []
    if not owned:
        for path in (PANEL, ETC_XUI):
            if path.exists():
                conflicts.append(str(path))
        ports_cfg = host["ports"]
        check_ports = {80, templates.INTERNAL_PANEL_PORT, ports_cfg["caddy"], ports_cfg["panel"]}
        check_ports.add(ports_cfg["entry"] if host["id"] == "master" else ports_cfg["vless"])
        for row in run("ss", "-H", "-ltn", check=False).splitlines():
            parts = row.split()
            if len(parts) < 4:
                continue
            try:
                p = int(parts[3].rsplit(":", 1)[1])
            except ValueError:
                continue
            if p in check_ports:
                conflicts.append(parts[3])
    services = ["ssh", "caddy", "x-ui", "fail2ban", "systemd-timesyncd"]
    if host["id"] == "master":
        services.append("haproxy")
    if has_bot:
        services.append("docker")
    active = run("systemctl", "is-active", *services, check=False).splitlines()
    return {
        "id": host["id"],
        "ip": host["ip"],
        "os": ver,
        "free_mb": shutil.disk_usage("/").free // (1024 * 1024),
        "owned": owned,
        "ready": (STATE / "complete").is_file(),
        "conflicts": conflicts,
        "services": dict(zip(services, active)),
    }


def packages(host: dict, *, lab: bool = False, has_bot: bool = False) -> dict:
    state = inspect_host(host, lab=lab, has_bot=has_bot)
    if state["conflicts"] or (not state["owned"] and state["free_mb"] < 1500):
        raise RuntimeError(f"Конфликт или мало места на {host['id']}: {state['conflicts']}")
    STATE.mkdir(mode=0o700, parents=True, exist_ok=True)
    CACHE.mkdir(mode=0o700, parents=True, exist_ok=True)
    save(STATE / "owner", host["id"])
    items = [
        "caddy",
        "ufw",
        "fail2ban",
        "python3-systemd",
        "systemd-timesyncd",
        "openssl",
        "ca-certificates",
        "kmod",
        "iproute2",
        "curl",
        "openssh-client",
    ]
    if host["id"] == "master":
        items.append("haproxy")
    if has_bot:
        items.extend(["docker.io", "docker-compose"])
        if state["os"].startswith("13."):
            items.append("docker-cli")
    items = sorted(set(items))
    marker = STATE / "packages"
    if (
        not marker.exists()
        or marker.read_text(encoding="utf-8") != str(items)
        or any("install ok installed" not in run("dpkg-query", "-s", p, check=False) for p in items)
    ):
        opts = [
            "-o", "Acquire::Retries=2",
            "-o", "Acquire::http::Timeout=25",
            "-o", "DPkg::Lock::Timeout=60",
        ]
        run("apt-get", *opts, "-o", "APT::Update::Error-Mode=any", "update", "-qq", timeout=300)
        run("apt-get", *opts, "install", "--no-install-recommends", "-yq", *items, timeout=600)
        save(marker, str(items))
    return {"packages": items}


def _apply_ufw_panel_peers(panel_port: int, trusted: list[str]) -> list[str]:
    sources = sorted({str(ipaddress.IPv4Address(addr)) for addr in trusted})
    marker = STATE / "trusted.json"
    prev = json.loads(marker.read_text(encoding="utf-8")) if marker.is_file() else []
    for addr in sources:
        run("ufw", "allow", "from", addr, "to", "any", "port", str(panel_port), "proto", "tcp")
    for addr in set(prev) - set(sources):
        run(
            "ufw", "--force", "delete",
            "allow", "from", addr, "to", "any", "port", str(panel_port), "proto", "tcp",
            check=False,
        )
    save(marker, json.dumps(sources))
    return sources


def system(host: dict, *, trusted: list[str], lab: bool = False, has_bot: bool = False) -> dict:
    check_host(host, lab=lab)
    if not (STATE / "owner").is_file():
        raise RuntimeError("Нет отметки установки Sally Deploy")
    run("modprobe", "tcp_bbr", check=False)
    run("modprobe", "sch_fq", check=False)
    save("/etc/modules-load.d/sally.conf", "tcp_bbr\nsch_fq\n", 0o644)
    sysctl_path = "/etc/sysctl.d/98-sally.conf"
    save(sysctl_path, "net.core.default_qdisc = fq\nnet.ipv4.tcp_congestion_control = bbr\n", 0o644)
    run("sysctl", "-p", sysctl_path, check=False)

    ssh_port = int(host.get("ssh_port", 22))
    changed = save(
        "/etc/fail2ban/jail.d/99-sally.local",
        f"[sshd]\nenabled = true\nbackend = systemd\nport = {ssh_port}\n",
        0o644,
    )
    run("systemctl", "enable", "--now", "systemd-timesyncd", "fail2ban")
    if changed:
        run("systemctl", "restart", "fail2ban")
    if has_bot:
        run("systemctl", "enable", "--now", "docker")

    # CRITICAL: Always allow active SSH port (and live SSH_CONNECTION port if set) BEFORE enabling UFW.
    run("ufw", "allow", f"{ssh_port}/tcp")
    ssh_conn = os.environ.get("SSH_CONNECTION", "").split()
    if len(ssh_conn) >= 4 and ssh_conn[3].isdigit():
        live_ssh_port = int(ssh_conn[3])
        if 1 <= live_ssh_port <= 65535 and live_ssh_port != ssh_port:
            run("ufw", "allow", f"{live_ssh_port}/tcp")
    run("ufw", "allow", "80/tcp")
    entry_port = host["ports"]["entry"] if host["id"] == "master" else host["ports"]["vless"]
    run("ufw", "allow", f"{entry_port}/tcp")
    if host.get("hy2"):
        run("ufw", "allow", f"{host['ports']['hy2']}/udp")
    sources = _apply_ufw_panel_peers(host["ports"]["panel"], trusted)

    if "Status: active" not in run("ufw", "status", check=False):
        run("ufw", "default", "deny", "incoming")
        run("ufw", "default", "allow", "outgoing")
        run("ufw", "--force", "enable")
    return {"sources": sources}


def update_ufw_peers(host: dict, *, trusted: list[str], lab: bool = False) -> dict:
    check_host(host, lab=lab)
    return {"sources": _apply_ufw_panel_peers(host["ports"]["panel"], trusted)}


def panel(
    host: dict,
    *,
    password: str | None,
    master_binary_sha256: str = "",
    lab: bool = False,
    auto: bool = False,
) -> dict:
    check_host(host, lab=lab)
    if not (STATE / "owner").is_file():
        raise RuntimeError("Нет отметки установки Sally Deploy")

    is_master = host["id"] == "master"
    existing_base = (STATE / "web_base_path").read_text(encoding="utf-8").strip() if (STATE / "web_base_path").is_file() else ""
    web_base = existing_base or (f"/{secrets.token_hex(8)}/" if is_master else "/")

    if not (STATE / "panel-installed").is_file():
        stock_archive = CACHE / "panel.tgz"
        if not stock_archive.is_file() or digest(stock_archive) != ARCHIVE_SHA:
            raise RuntimeError("Отсутствует или повреждён архив 3x-ui 3.13.0")
        if PANEL.exists() and not (STATE / "extracting").is_file():
            raise RuntimeError("Каталог 3x-ui уже существует")
        save(STATE / "extracting", ARCHIVE_SHA)
        run("tar", "-xzf", str(stock_archive), "-C", str(PANEL.parent), "--no-same-owner")
        if is_master:
            patched = CACHE / "x-ui-sally"
            if not patched.is_file():
                raise RuntimeError("Отсутствует пропатченный бинарник x-ui-sally")
            actual_sha = digest(patched)
            if master_binary_sha256 and actual_sha != master_binary_sha256:
                raise RuntimeError("SHA-256 бинарника x-ui-sally не совпал")
            shutil.copyfile(patched, PANEL / "x-ui")
        for rel in ("x-ui", "bin/xray-linux-amd64", "bin/mtg-linux-amd64"):
            p = PANEL / rel
            if p.exists() and os.name == "posix":
                os.chmod(p, 0o755)
        ETC_XUI.mkdir(exist_ok=True, mode=0o700)
        SYSTEMD_DIR.mkdir(parents=True, exist_ok=True)
        save(SYSTEMD_DIR / "x-ui.service", (PANEL / "x-ui.service.debian").read_bytes(), 0o644)
        run("systemctl", "daemon-reload")
        save(STATE / "panel-installed", master_binary_sha256 or ARCHIVE_SHA)

    if not (STATE / "configured").is_file():
        if auto and not password:
            secret_file = STATE / "lab.password"
            if not secret_file.is_file():
                save(secret_file, secrets.token_urlsafe(21))
            password = secret_file.read_text(encoding="utf-8").strip()
        if not password:
            raise RuntimeError("Требуется пароль панели")
        run("systemctl", "stop", "x-ui", check=False)
        temp_pw = secrets.token_urlsafe(27)
        out = run(
            "./x-ui",
            "setting",
            "-listenIP", "127.0.0.1",
            "-port", str(templates.INTERNAL_PANEL_PORT),
            "-webBasePath", web_base,
            "-username", host["login"],
            "-password", temp_pw,
            cwd=PANEL,
        )
        if "updated successfully" not in out:
            raise RuntimeError("Инициализация 3x-ui не удалась")
        save(STATE / "web_base_path", web_base)

        scopes = ("admin",) if is_master else ("admin", "node-sync")
        for scope in scopes:
            tok_out = run(
                "./x-ui",
                "setting",
                "-getApiToken",
                "-tokenName", "sally-" + scope,
                "-tokenScope", scope,
                cwd=PANEL,
            )
            match = re.search(r"apiToken:\s*(\S+)", tok_out)
            if not match:
                raise RuntimeError("Не удалось создать API-токен " + scope)
            save(STATE / f"{scope}.token", match[1])

        run("systemctl", "enable", "--now", "x-ui")
        wait_panel()
        api(
            "setting/updateUser",
            {
                "oldUsername": host["login"],
                "oldPassword": temp_pw,
                "newUsername": host["login"],
                "newPassword": password,
            },
        )
        save(STATE / "configured", host["login"])
    else:
        if not (STATE / "web_base_path").is_file():
            save(STATE / "web_base_path", web_base)
        run("systemctl", "enable", "--now", "x-ui")
        wait_panel()

    schedule_geo()
    result = {"web_base_path": _web_base_path()}
    if not is_master:
        result["node_sync_token"] = (STATE / "node-sync.token").read_text(encoding="utf-8").strip()
    return result


def create_bot_api_token() -> str:
    marker = STATE / "bot-api.token"
    if marker.is_file():
        return marker.read_text(encoding="utf-8").strip()
    out = run(
        "./x-ui",
        "setting",
        "-getApiToken",
        "-tokenName", "sally-bot",
        "-tokenScope", "admin",
        cwd=PANEL,
    )
    match = re.search(r"apiToken:\s*(\S+)", out)
    if not match:
        raise RuntimeError("Не удалось создать API-токен для Telegram-бота")
    save(marker, match[1])
    return match[1]


def replace_config(service: str, path, text: str, validator: list[str], *, reload: bool | None = None):
    target = Path(path)
    old = target.read_bytes() if target.exists() else None
    if old != text.encode("utf-8"):
        candidate = STATE / f"{service}.candidate"
        save(candidate, text)
        run(*validator, str(candidate))
        if old is not None and not (STATE / f"{service}.original").is_file():
            save(STATE / f"{service}.original", old)
        save(target, text, 0o644)
        use_reload = (
            run("systemctl", "is-active", service, check=False) == "active"
            if reload is None
            else bool(reload)
        )
        action = "reload" if use_reload else "restart"
        try:
            run("systemctl", action, service)
        except Exception:
            if old is not None:
                save(target, old, 0o644)
                run("systemctl", action, service, check=False)
            raise
    run("systemctl", "enable", "--now", service)


def _install_hy2_cert_sync(domain: str, *, lab: bool) -> None:
    units = templates.render_cert_sync_units(domain, lab=lab)
    save("/usr/local/sbin/sally-cert-sync.py", units["script"], 0o755)
    c1 = save(SYSTEMD_DIR / "sally-cert-sync.service", units["service"], 0o644)
    c2 = save(SYSTEMD_DIR / "sally-cert-sync.path", units["path"], 0o644)
    c3 = save(SYSTEMD_DIR / "sally-cert-sync.timer", units["timer"], 0o644)
    if c1 or c2 or c3:
        run("systemctl", "daemon-reload")
    run("systemctl", "enable", "--now", "sally-cert-sync.path", "sally-cert-sync.timer")
    # Wait briefly for Caddy to issue initial certificate, then sync immediately.
    for _ in range(30):
        try:
            run("python3", "-I", "-B", "/usr/local/sbin/sally-cert-sync.py")
            return
        except RuntimeError:
            time.sleep(1)
    raise RuntimeError("Не удалось дождаться сертификата Caddy для HY2: " + domain)


def _check_panel_page(response) -> None:
    if response.status == 200 and response.headers.get_content_type() == "text/html":
        html = response.read(65536).lower()
        if b'id="app"' in html and b"login" in html:
            return
    raise RuntimeError("Вместо страницы входа 3x-ui получен неожиданный ответ")


def update_caddy_routes(host: dict, *, plan: dict | None = None, lab: bool = False) -> None:
    """Update only Caddyfile routes and verify HTTPS panel reachability without touching sites or HAProxy."""
    is_master = host["id"] == "master"
    web_base = _web_base_path()
    if is_master:
        if plan is None:
            raise ValueError("Для настройки web на мастере требуется план")
        master = plan["master"]
        caddy_cfg = templates.render_master_caddyfile(
            plan,
            sub_path=master["sub_path"],
            sub_json_path=master["sub_json_path"],
            web_base_path=web_base,
        )
    else:
        caddy_cfg = templates.render_node_caddyfile(host, lab=lab)
    replace_config(
        "caddy",
        "/etc/caddy/Caddyfile",
        caddy_cfg,
        ["caddy", "adapt", "--adapter", "caddyfile", "--config"],
    )
    panel_url = f"https://{host['domain']}:{host['ports']['panel']}{web_base}"
    wait_https(panel_url, lab=lab)


def web(host: dict, *, plan: dict | None = None, lab: bool = False) -> dict:
    check_host(host, lab=lab)
    WWW_ROOT.parent.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        WWW_ROOT.parent.chmod(0o755)

    is_master = host["id"] == "master"
    if is_master:
        if plan is None:
            raise ValueError("Для настройки web на мастере требуется план")
        master = plan["master"]
        domains = [(master["domain"], master["site"])]
        for n in plan["nodes"]:
            if n.get("cascade_domain"):
                domains.append((n["cascade_domain"], n.get("cascade_site", "minimal")))
        for dom, theme in domains:
            site_file = WWW_ROOT / dom / "index.html"
            if not site_file.exists():
                save(site_file, templates.render_decoy_html(dom, theme), 0o644)
        haproxy_cfg = templates.render_master_haproxy(plan)
        replace_config("haproxy", "/etc/haproxy/haproxy.cfg", haproxy_cfg, ["haproxy", "-c", "-f"])
    else:
        dom = host["domain"]
        site_file = WWW_ROOT / dom / "index.html"
        if not site_file.exists():
            save(site_file, templates.render_decoy_html(dom, host["site"]), 0o644)

    update_caddy_routes(host, plan=plan, lab=lab)

    if not is_master and host.get("hy2"):
        _install_hy2_cert_sync(host["domain"], lab=lab)

    return {"ca": CA_LOCAL.read_text(encoding="utf-8") if lab and CA_LOCAL.is_file() else ""}


def wait_https(panel_url: str, *, lab: bool) -> None:
    started = time.monotonic()
    can_restart = not lab and not (STATE / "complete").exists()
    ctx = None
    attempts = 30 if lab else 60
    for _ in range(attempts):
        try:
            if lab:
                if not CA_LOCAL.is_file():
                    time.sleep(1)
                    continue
                ctx = ssl.create_default_context(cafile=str(CA_LOCAL))
            with urllib.request.urlopen(panel_url, context=ctx, timeout=5) as resp:
                _check_panel_page(resp)
                break
        except urllib.error.HTTPError as exc:
            if exc.code < 500:
                raise RuntimeError(f"Панель вернула HTTP {exc.code}: {panel_url}") from exc
            time.sleep(1)
        except (ssl.SSLError, urllib.error.URLError) as exc:
            reason = exc.reason if isinstance(exc, urllib.error.URLError) else exc
            if (can_restart and isinstance(reason, ssl.SSLError)
                    and not isinstance(reason, ssl.SSLCertVerificationError)
                    and time.monotonic() - started >= 20):
                can_restart = False
                run("systemctl", "restart", "caddy")
            time.sleep(1)
        except OSError:
            time.sleep(1)
    else:
        raise RuntimeError("Не прошла проверка HTTPS панели: " + panel_url)


def _generate_x25519() -> tuple[str, str]:
    out = run(str(PANEL / "bin/xray-linux-amd64"), "x25519")
    priv = re.search(r"(?:PrivateKey|Private key):\s*(\S+)", out)
    pub = re.search(r"(?:Password(?:\s*\(PublicKey\))?|PublicKey|Public key):\s*(\S+)", out)
    if not priv or not pub:
        raise RuntimeError("Не удалось разобрать вывод xray x25519")
    return priv[1], pub[1]


def read_xray():
    response = api("xray/", {})
    obj = json.loads(response) if isinstance(response, str) else response
    template = obj["xraySetting"]
    return (json.loads(template) if isinstance(template, str) else template), obj.get("outboundTestUrl", "")


def wait_xray():
    for _ in range(15):
        if api("server/status")["xray"]["state"] == "running":
            return
        time.sleep(1)
    raise RuntimeError("Xray не запустился")


def write_xray(template, test_url):
    api("xray/update", {"xraySetting": json.dumps(template, ensure_ascii=False), "outboundTestUrl": test_url})
    api("server/restartXrayService", {})
    wait_xray()


def configure_node_xray(node: dict, *, lab: bool = False) -> dict:
    """Configure DoH/DoT + dns_out and local REALITY (+ optional HY2) inbounds on a foreign node."""
    check_host(node, lab=lab)
    tpl, test_url = read_xray()
    write_xray(templates.merge_node_xray_dns(tpl), test_url)

    existing = api("inbounds/list") or []
    vless_port = node["ports"]["vless"]
    vless_ib = next(
        (ib for ib in existing if ib.get("protocol") == "vless" and ib.get("port") == vless_port),
        None,
    )
    if vless_ib is None:
        priv, pub = _generate_x25519()
        short_ids = [secrets.token_hex(4), secrets.token_hex(8)]
        xhttp_path = f"/api/v2/{secrets.token_hex(6)}" if node["transport"] == "xhttp" else ""
        if node["transport"] == "xhttp":
            payload = templates.build_vless_xhttp_inbound(
                node,
                private_key=priv,
                public_key=pub,
                short_ids=short_ids,
                xhttp_path=xhttp_path,
            )
        else:
            payload = templates.build_vless_tcp_inbound(
                node,
                private_key=priv,
                public_key=pub,
                short_ids=short_ids,
            )
        created = api("inbounds/add", payload)
        vless_id = created["id"]
    else:
        vless_id = vless_ib["id"]
        ss = vless_ib.get("streamSettings")
        if isinstance(ss, str):
            ss = json.loads(ss)
        rs = ss.get("realitySettings") or {}
        pub = (rs.get("settings") or {}).get("publicKey", "")
        short_ids = rs.get("shortIds") or []
        xhttp_path = (ss.get("xhttpSettings") or {}).get("path", "")

    hy2_id = None
    if node.get("hy2"):
        hy2_port = node["ports"]["hy2"]
        hy2_ib = next(
            (ib for ib in existing if ib.get("protocol") == "hysteria" and ib.get("port") == hy2_port),
            None,
        )
        if hy2_ib is None:
            created_hy = api("inbounds/add", templates.build_hy2_inbound(node))
            hy2_id = created_hy["id"]
        else:
            hy2_id = hy2_ib["id"]

    return {
        "vless_inbound_id": vless_id,
        "hy2_inbound_id": hy2_id,
        "public_key": pub,
        "short_id": short_ids[0] if short_ids else "",
        "xhttp_path": xhttp_path,
    }


def client_fingerprint(client, protocol):
    field = {"vless": "uuid", "vmess": "uuid", "hysteria": "auth"}.get(protocol, "password")
    value = client.get(field)
    return hashlib.sha256(value.encode()).hexdigest() if value else ""


def get_client(email):
    return api("clients/get?" + urllib.parse.urlencode({"email": email}))


def live_assignments():
    """Read local memberships without requiring an admin token on external nodes."""
    uri = f"file:{(ETC_XUI / 'x-ui.db').as_posix()}?mode=ro"
    with closing(sqlite3.connect(uri, uri=True, timeout=5)) as db:
        db.row_factory = sqlite3.Row
        rows = db.execute("""
            SELECT i.tag, i.protocol, i.port, c.email, c.uuid, c.auth, c.password
            FROM client_inbounds ci JOIN clients c ON c.id=ci.client_id
            JOIN inbounds i ON i.id=ci.inbound_id
            WHERE i.node_id IS NULL AND i.enable=1 AND c.enable=1
        """)
        return [
            {"tag": r["tag"], "port": r["port"], "protocol": r["protocol"], "email": r["email"],
             "fingerprint": client_fingerprint(dict(r), r["protocol"])}
            for r in rows
        ]


def attach_client(email, inbound_id):
    api(f"clients/{urllib.parse.quote(email, safe='')}/attach", {"inboundIds": [inbound_id]})
    if inbound_id not in get_client(email)["inboundIds"]:
        raise RuntimeError(f"3x-ui не подтвердила привязку к инбаунду {inbound_id}")


def find_service_client(email):
    try:
        return get_client(email)
    except RuntimeError as exc:
        # A failed request must never be treated as permission to create a client.
        if "record not found" not in str(exc).lower():
            raise
        return None


def service_uuid(record, email):
    client = record["client"]
    if client["email"] != email or not client["enable"]:
        raise RuntimeError(f"Проверьте служебного клиента {email}: имя или статус")
    try:
        return str(uuid.UUID(client.get("uuid") or ""))
    except ValueError as exc:
        raise RuntimeError(f"Некорректный UUID служебного клиента {email}") from exc


def add_cascade_client(node: dict, *, client_uuid: str, email: str, expected=None) -> dict:
    if email != f"sally-cascade-{node['id']}":
        raise RuntimeError("Неверное имя служебного клиента")
    matches = [
        ib for ib in api("inbounds/list") or []
        if ib.get("protocol") == "vless" and ib.get("port") == node["ports"]["vless"]
        and not ib.get("nodeId") and ib.get("enable", True)
    ]
    if len(matches) != 1:
        raise RuntimeError("Для каскада нужен один активный VLESS-инбаунд на заданном порту")
    inbound_id = matches[0]["id"]
    record = find_service_client(email)
    if record is None:
        api("clients/add", {
            "client": {"email": email, "uuid": expected or client_uuid, "enable": True,
                       "flow": "xtls-rprx-vision" if node["transport"] == "tcp" else ""},
            "inboundIds": [inbound_id],
        })
        record = get_client(email)
    identity = service_uuid(record, email)
    if expected and identity != expected:
        raise RuntimeError(f"UUID {email} отличается от записи на мастере")
    if inbound_id not in record["inboundIds"]:
        attach_client(email, inbound_id)
    return {"uuid": identity, "email": email}


def configure_master_subscriptions(plan: dict, *, profile: dict) -> dict:
    master = plan["master"]
    settings = api("setting/all", {}) or {}
    updated = dict(settings)
    if master["subscriptions"]:
        domain = master["domain"]
        updated["subEnable"] = True
        updated["subListen"] = "127.0.0.1"
        updated["subPort"] = master["ports"]["sub"]
        updated["subPath"] = master["sub_path"]
        updated["subJsonEnable"] = True
        updated["subJsonPath"] = master["sub_json_path"]
        entry_port = master["ports"]["entry"]
        updated["subURI"] = templates.public_url(domain, entry_port, master["sub_path"])
        updated["subJsonURI"] = templates.public_url(domain, entry_port, master["sub_json_path"])
        updated["subJsonAutoDetect"] = True
        updated["subJsonUserAgentRegex"] = templates.DEFAULT_SUB_UA_REGEX
        updated["subJsonRoutingRules"] = templates.build_happ_routing_uri(profile, domain)
        updated["subTitle"] = "Sally VPN"
    else:
        updated["subEnable"] = False
        updated["subJsonEnable"] = False
    api("setting/update", updated)
    run("systemctl", "restart", "x-ui")
    wait_panel()
    return {"subscriptions": master["subscriptions"]}


def schedule_geo() -> None:
    base = _web_base_path()
    save(
        STATE / "geo.py",
        (
            "import json, urllib.request\n"
            "from pathlib import Path\n"
            f"token = Path({str(STATE / 'admin.token')!r}).read_text().strip()\n"
            f"req = urllib.request.Request('http://127.0.0.1:{templates.INTERNAL_PANEL_PORT}{base}panel/api/server/updateGeofile',\n"
            "    headers={'Authorization': 'Bearer ' + token}, data=b'')\n"
            "with urllib.request.urlopen(req, timeout=420) as resp:\n"
            "    if not json.load(resp).get('success'):\n"
            "        raise SystemExit('Geo update failed')\n"
        ),
    )
    c1 = save(
        SYSTEMD_DIR / "sally-geo.service",
        (
            "[Unit]\nDescription=Sally GeoIP/GeoSite refresh\nAfter=network-online.target x-ui.service\n\n"
            "[Service]\nType=oneshot\n"
            f"ExecStart=/usr/bin/python3 -I -B {STATE / 'geo.py'}\n"
            "TimeoutStartSec=10min\n"
        ),
        0o644,
    )
    c2 = save(
        SYSTEMD_DIR / "sally-geo.timer",
        (
            "[Unit]\nDescription=Weekly Sally geodata refresh\n\n"
            "[Timer]\nOnCalendar=Sun *-*-* 04:10:00 UTC\nRandomizedDelaySec=30min\nPersistent=yes\n\n"
            "[Install]\nWantedBy=timers.target\n"
        ),
        0o644,
    )
    if c1 or c2:
        run("systemctl", "daemon-reload")
    run("systemctl", "enable", "--now", "sally-geo.timer")


def _chown_bot_dir(path: Path, mode: int) -> None:
    path.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        os.chown(path, 10001, 10001)
        os.chmod(path, mode)


def _wait_bot_ready(compose_cmd: list[str]) -> bool:
    for _ in range(30):
        try:
            out = run(
                *compose_cmd,
                "exec",
                "-T",
                "bot",
                "python",
                "-c",
                "import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:8080/ready', timeout=5).read().decode())",
                check=False,
                cwd=BOT_DIR,
            )
            if '"ready":true' in out.replace(" ", ""):
                return True
        except RuntimeError:
            pass
        time.sleep(2)
    raise RuntimeError("Контейнер sally-vpn-bot не перешёл в состояние ready")


def deploy_bot(
    *,
    bundle_b64: str,
    lab: bool,
    panel_url: str,
    subscription_base: str,
    panel_token: str = "",
    bot_token: str = "",
    owner_id: int | None = None,
    start: bool = True,
) -> dict:
    BOT_DIR.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        os.chmod(BOT_DIR, 0o755)
    raw = base64.b64decode(bundle_b64)
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as archive:
        for member in archive:
            if not member.isfile():
                continue
            name = member.name.lstrip("./")
            if ".." in Path(name).parts or name.startswith("/"):
                raise ValueError("Небезопасный путь в архиве бота: " + name)
            target = BOT_DIR / name
            extracted = archive.extractfile(member)
            if extracted is None:
                continue
            save(target, extracted.read(), 0o644)

    compose_cmd = compose_command()

    if lab:
        save(
            BOT_DIR / "lab.env.example",
            f"BOT_TOKEN=\nOWNER_ID=\nPANEL_TOKEN=\nPANEL_URL={panel_url}\nSUBSCRIPTION_BASE={subscription_base}\n",
            0o600,
        )
        compose_text = (BOT_DIR / "compose.yaml").read_text(encoding="utf-8").replace(
            "env_file: .env", "env_file: lab.env.example"
        )
        save(BOT_DIR / "compose.lab.yaml", compose_text, 0o644)
        run(*compose_cmd, "-f", "compose.lab.yaml", "config", "-q", cwd=BOT_DIR)
        return {"mode": "staged"}

    if not bot_token or not owner_id or not panel_token or not subscription_base:
        raise ValueError("Для боевого запуска бота нужны BOT_TOKEN, OWNER_ID, PANEL_TOKEN и SUBSCRIPTION_BASE")

    _chown_bot_dir(BOT_DIR / "data", 0o700)
    _chown_bot_dir(BOT_DIR / "diag-runtime", 0o750)
    _chown_bot_dir(BOT_DIR / "secrets", 0o700)
    env_body = (
        f"BOT_TOKEN={bot_token}\n"
        f"OWNER_ID={owner_id}\n"
        f"PANEL_URL={panel_url}\n"
        f"PANEL_TOKEN={panel_token}\n"
        f"SUBSCRIPTION_BASE={subscription_base}\n"
    )
    save(BOT_DIR / ".env", env_body, 0o600)

    exporter = BOT_DIR / "deploy/diag/sally-export-outbounds.py"
    if exporter.is_file() and PANEL.exists():
        save("/usr/local/sbin/sally-export-outbounds.py", exporter.read_bytes(), 0o755)
        for unit in ("sally-export-outbounds.service", "sally-export-outbounds.path"):
            unit_src = BOT_DIR / "deploy/diag" / unit
            if unit_src.is_file():
                save(SYSTEMD_DIR / unit, unit_src.read_bytes(), 0o644)
        run("systemctl", "daemon-reload")
        run("systemctl", "enable", "--now", "sally-export-outbounds.path", check=False)
        if start:
            run("systemctl", "start", "sally-export-outbounds.service", check=False)

    if not start:
        run(*compose_cmd, "build", cwd=BOT_DIR, timeout=600)
        return {"mode": "built"}

    run(*compose_cmd, "up", "-d", "--build", cwd=BOT_DIR, timeout=600)
    _wait_bot_ready(compose_cmd)
    return {"mode": "running"}


def start_bot(*, lab: bool) -> dict:
    if lab:
        return {"mode": "staged"}
    if (SYSTEMD_DIR / "sally-export-outbounds.service").is_file():
        run("systemctl", "start", "sally-export-outbounds.service", check=False)
    compose_cmd = compose_command()
    run(*compose_cmd, "up", "-d", cwd=BOT_DIR, timeout=180)
    _wait_bot_ready(compose_cmd)
    return {"mode": "running"}


def teardown(host: dict) -> dict:
    """Remove all Sally-installed services, files, and UFW rules while preserving SSH."""
    if BOT_DIR.is_dir():
        compose_cmd = compose_command()
        run(*compose_cmd, "down", "--remove-orphans", check=False, cwd=BOT_DIR)
        _rm_tree(BOT_DIR)

    units = [
        "sally-geo.timer",
        "sally-geo.service",
        "sally-cert-sync.timer",
        "sally-cert-sync.path",
        "sally-cert-sync.service",
        "sally-export-outbounds.path",
        "sally-export-outbounds.service",
        "x-ui.service",
        "caddy.service",
    ]
    if host["id"] == "master":
        units.append("haproxy.service")
    for unit in units:
        run("systemctl", "disable", "--now", unit, check=False)

    for unit_file in (
        "x-ui.service",
        "sally-geo.timer",
        "sally-geo.service",
        "sally-cert-sync.timer",
        "sally-cert-sync.path",
        "sally-cert-sync.service",
        "sally-export-outbounds.path",
        "sally-export-outbounds.service",
        "x-ui.service.d/20-sally.conf",
    ):
        _rm_tree(SYSTEMD_DIR / unit_file)
    run("systemctl", "daemon-reload", check=False)

    # Delete only Sally-managed UFW rules — NEVER touch ssh_port!
    panel_port = host["ports"]["panel"]
    entry_port = host["ports"]["entry"] if host["id"] == "master" else host["ports"]["vless"]
    trusted_file = STATE / "trusted.json"
    trusted = json.loads(trusted_file.read_text(encoding="utf-8")) if trusted_file.is_file() else []
    for addr in trusted:
        run(
            "ufw", "--force", "delete",
            "allow", "from", addr, "to", "any", "port", str(panel_port), "proto", "tcp",
            check=False,
        )
    run("ufw", "--force", "delete", "allow", "80/tcp", check=False)
    run("ufw", "--force", "delete", "allow", f"{entry_port}/tcp", check=False)
    if host.get("hy2"):
        run("ufw", "--force", "delete", "allow", f"{host['ports']['hy2']}/udp", check=False)

    for path in (
        PANEL,
        ETC_XUI,
        "/var/www/sally",
        "/etc/sally-certs",
        "/etc/caddy/Caddyfile",
        "/usr/local/sbin/sally-cert-sync.py",
        "/usr/local/sbin/sally-export-outbounds.py",
        "/etc/fail2ban/jail.d/99-sally.local",
        "/etc/sysctl.d/98-sally.conf",
        "/etc/modules-load.d/sally.conf",
        CACHE,
        STATE,
    ):
        _rm_tree(path)
    if host["id"] == "master":
        _rm_tree("/etc/haproxy/haproxy.cfg")
    return {"removed": True}


def compose_command():
    return ["docker", "compose"] if run("docker", "compose", "version", check=False) else ["docker-compose"]


def _check_bot_panel_access(compose_cmd: list[str]) -> None:
    """Verify the running bot container can make an authenticated API call to PANEL_URL."""
    probe = (
        "import json, os, urllib.request; "
        "url = os.environ['PANEL_URL'].rstrip('/') + '/panel/api/inbounds/list'; "
        "req = urllib.request.Request(url, headers={'Authorization': 'Bearer ' + os.environ['PANEL_TOKEN']}); "
        "res = json.loads(urllib.request.urlopen(req, timeout=10).read().decode()); "
        "assert res.get('success'), res"
    )
    run(*compose_cmd, "exec", "-T", "bot", "python", "-c", probe, cwd=BOT_DIR)


def update_bot_panel_url(url: str, *, lab: bool):
    env_file = BOT_DIR / ("lab.env.example" if lab else ".env")
    old = env_file.read_text(encoding="utf-8")
    new, count = re.subn(r"^PANEL_URL=.*$", lambda _: "PANEL_URL=" + url, old, flags=re.MULTILINE)
    if count != 1:
        raise RuntimeError("Ожидалась одна переменная PANEL_URL")
    save(env_file, new)
    cmd = compose_command()
    if lab:
        run(*cmd, "-f", "compose.lab.yaml", "config", "-q", cwd=BOT_DIR)
    else:
        run(*cmd, "up", "-d", "--no-deps", "bot", cwd=BOT_DIR)
        _wait_bot_ready(cmd)
        _check_bot_panel_access(cmd)


def service_status(host, *, lab, has_bot):
    names = ["x-ui", "caddy"]
    if host["id"] == "master":
        names.append("haproxy")
    states = run("systemctl", "is-active", *names, check=False).splitlines()
    services = dict(zip(names, states))
    if has_bot:
        for name in ("bot", "diag"):
            if lab:
                services[name] = "lab (без запуска)"
                continue
            cid = run(*compose_command(), "ps", "-q", name, cwd=BOT_DIR, check=False)
            services[name] = run("docker", "inspect", "-f",
                                 "{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}",
                                 cid, check=False) if cid else "stopped"
    return {"path": _web_base_path(), "services": services}


def set_panel_path(host, path, *, plan, lab):
    if not re.fullmatch(r"/(?:[a-zA-Z0-9_-]+/)?", path):
        raise ValueError("Недопустимый путь")
    result = run("./x-ui", "setting", "-webBasePath", path, cwd=PANEL)
    if "Base URI path set successfully" not in result:
        raise RuntimeError("Панель не приняла webBasePath")
    save(STATE / "web_base_path", path)
    run("systemctl", "restart", "x-ui")
    wait_panel()
    schedule_geo()
    update_caddy_routes(host, plan=plan, lab=lab)


def node_vless(host):
    matches = [ib for ib in api("inbounds/list") if ib["protocol"] == "vless"
               and ib["port"] == host["ports"]["vless"] and not ib.get("nodeId")]
    if len(matches) != 1:
        raise RuntimeError("Ожидался один локальный VLESS")
    return matches[0]


def sync_flows(host, actual, wanted):
    # A panel form save retains stored clients. Repair only the affected inbound links.
    def flows(ib):
        return {(c["email"], c["id"]): c.get("flow", "") for c in ib["settings"]["clients"]}

    current, expected = flows(actual), flows(wanted)
    if current.keys() != expected.keys():
        raise RuntimeError("Изменился состав клиентов VLESS")
    for identity, flow in expected.items():
        if current[identity] != flow:
            query = urllib.parse.urlencode({"email": identity[0], "inboundIds": wanted["id"]})
            api("clients/update?" + query, {"flow": flow})
    if flows(node_vless(host)) != expected:
        raise RuntimeError("Панель не применила flow клиентов")


def _parse_xui_version(text: str) -> tuple[int, int, int] | None:
    match = re.search(r"\bv?(\d+)\.(\d+)\.(\d+)\b", text or "")
    if not match:
        return None
    return int(match[1]), int(match[2]), int(match[3])


def _check_xui_db_readonly(db_path: Path) -> None:
    if not db_path.is_file():
        raise RuntimeError(f"База 3x-ui не найдена: {db_path}")
    uri = f"file:{db_path.as_posix()}?mode=ro"
    conn = sqlite3.connect(uri, uri=True, timeout=5.0)
    try:
        row = conn.execute("PRAGMA quick_check").fetchone()
    finally:
        conn.close()
    if not row or str(row[0]).lower() != "ok":
        raise RuntimeError(f"Проверка целостности {db_path} не пройдена: {row}")


def _sync_slots(master_ip):
    fname = f"sally-sync-{ipaddress.IPv4Address(master_ip)}.json"
    path = STATE / fname
    legacy = ETC_XUI / fname
    src = path if path.exists() else (legacy if legacy.exists() else None)
    slots = json.loads(src.read_text(encoding="utf-8")) if src else {}
    if not isinstance(slots, dict) or set(slots) - {"active", "pending", "retired", "db_id"}:
        raise RuntimeError("Некорректный файл имён токенов Sally")
    retired = slots.get("retired", [])
    if not isinstance(retired, list) or ("db_id" in slots and not ("pending" in slots or "active" in slots)):
        raise RuntimeError("Некорректный этап регистрации ноды")
    names = [slots[k] for k in ("active", "pending") if k in slots] + retired
    if any(not isinstance(n, str) or not re.fullmatch(r"sally-node-sync-[0-9a-f]{32}", n) for n in names):
        raise RuntimeError("Некорректное имя токена Sally")
    if len(set(names)) != len(names):
        raise RuntimeError("Повтор имени токена Sally")
    if src == legacy:
        save(path, json.dumps(slots))
        legacy.unlink(missing_ok=True)
    return path, slots


def _revoke_slots(names) -> str:
    if not names:
        return ""
    db_path = ETC_XUI / "x-ui.db"
    if not db_path.is_file():
        return "Не найдена SQLite-база 3x-ui; удалите токены вручную в панели: " + ", ".join(names)
    # 3x-ui 3.13 CLI has no revoke operation. Match only recorded names and scope.
    uri = f"file:{db_path.as_posix()}?mode=rw"
    try:
        with closing(sqlite3.connect(uri, uri=True, timeout=15)) as db, db:
            db.executemany("DELETE FROM api_tokens WHERE name=? AND scope='node-sync'", [(name,) for name in names])
    except sqlite3.OperationalError as exc:
        return f"Не удалось отозвать токены в SQLite ({exc}); удалите вручную: {', '.join(names)}"
    return ""


def registered_existing_node(master_ip, slot, db_id):
    path, slots = _sync_slots(master_ip)
    if slots.get("pending") != slot:
        raise RuntimeError("Изменился ожидающий токен ноды")
    save(path, json.dumps({**slots, "db_id": db_id}))


def confirm_existing_node(master_ip, slot):
    path, slots = _sync_slots(master_ip)
    retired = slots.get("retired", [])
    if slots.get("pending") == slot:
        if "active" in slots:
            retired.append(slots["active"])
        # Commit before revoke. Interrupted cleanup can repeat the scoped DELETE.
        slots.pop("pending")
        slots.update(active=slot, retired=retired)
        save(path, json.dumps(slots))
    elif slots.get("active") != slot or "pending" in slots:
        raise RuntimeError("Изменился ожидающий токен ноды")
    warning = _revoke_slots(retired)
    save(path, json.dumps({"active": slot, "retired": retired} if warning else {"active": slot}))
    return {"warning": warning} if warning else {}


def _master_rule(master_ip, port):
    if not shutil.which("ufw"):
        return None
    status = run("ufw", "status")
    if "Status: active" not in status:
        return None
    for line in status.splitlines():
        rule, _, comment = line.partition("#")
        if rule.split() == [f"{port}/tcp", "ALLOW", master_ip]:
            return "owned" if comment.strip() == "sally-node-sync" else "foreign"
    return "missing"


def attach_existing_node(node: dict, *, master_ip: str) -> dict:
    """Safely inspect an existing 3x-ui node and prepare node-sync access without modifying Xray or sites."""
    if os.name == "posix" and os.geteuid() != 0:
        raise RuntimeError("Требуются права root")
    if not (PANEL / "x-ui").is_file():
        raise RuntimeError(f"На ноде {node['id']} не найден бинарник {PANEL / 'x-ui'}")
    if run("systemctl", "is-active", "x-ui", check=False).strip() != "active":
        raise RuntimeError(f"Служба x-ui на ноде {node['id']} не активна")

    ver_out = run("./x-ui", "-v", cwd=PANEL)
    parsed = _parse_xui_version(ver_out)
    if parsed is None:
        raise RuntimeError(f"Не удалось определить версию 3x-ui на ноде {node['id']}: {ver_out!r}")
    ver_str = ".".join(str(x) for x in parsed)
    if parsed < (3, 13, 0):
        raise RuntimeError(
            f"На ноде {node['id']} установлена 3x-ui {ver_str}; для подключения требуется >= 3.13.x с поддержкой node-sync"
        )
    warning = ""
    if parsed[:2] != (3, 13):
        warning = f"Версия 3x-ui на ноде {node['id']} ({ver_str}) отличается от ветки 3.13.x"
    elif parsed != (3, 13, 0):
        warning = f"Версия 3x-ui на ноде {node['id']} ({ver_str}) отличается от мастера (3.13.0)"

    _check_xui_db_readonly(ETC_XUI / "x-ui.db")

    raw_base = str(node.get("panel_base_path") or "").strip()
    if not raw_base:
        show_out = run("./x-ui", "setting", "-show", "true", cwd=PANEL)
        m_base = re.search(r"webBasePath:\s*(\S+)", show_out)
        raw_base = m_base[1].strip() if m_base else "/"
    try:
        base_path = templates.normalize_web_base_path(raw_base)
    except ValueError as exc:
        raise RuntimeError(str(exc)) from exc

    path, slots = _sync_slots(master_ip)
    port = node["ports"]["panel"]
    if _master_rule(master_ip, port) == "missing":
        run("ufw", "allow", "from", master_ip, "to", "any", "port", str(port),
            "proto", "tcp", "comment", "sally-node-sync")

    info = {"version": ver_str, "warning": warning, "web_base_path": base_path}
    if "db_id" in slots:
        return {**info, "slot": slots.get("pending") or slots["active"], "db_id": slots["db_id"]}
    if "pending" in slots:
        # The previous registration response may have been lost. Reissuing by
        # that name would invalidate the credential already in use on master.
        slots.setdefault("retired", []).append(slots["pending"])
    slots["pending"] = "sally-node-sync-" + secrets.token_hex(16)
    save(path, json.dumps(slots))
    tok_out = run(
        "./x-ui",
        "setting",
        "-getApiToken",
        "-tokenName",
        slots["pending"],
        "-tokenScope",
        "node-sync",
        cwd=PANEL,
    )
    match = re.search(r"apiToken:\s*(\S+)", tok_out)
    if not match:
        raise RuntimeError(f"Не удалось получить node-sync токен на ноде {node['id']}")

    return {**info, "node_sync_token": match[1], "slot": slots["pending"]}


def detach_existing_node(node: dict, *, master_ip: str, remove_rule: bool = True) -> dict:
    path, slots = _sync_slots(master_ip)
    names = [slots[k] for k in ("active", "pending") if k in slots]
    names.extend(slots.get("retired", []))
    if names:
        save(path, json.dumps({"retired": names}))
    warning = _revoke_slots(names)
    if not warning:
        path.unlink(missing_ok=True)
    port = node["ports"]["panel"]
    if remove_rule and _master_rule(master_ip, port) == "owned":
        run("ufw", "--force", "delete", "allow", "from", master_ip, "to", "any",
            "port", str(port), "proto", "tcp")
        if _master_rule(master_ip, port) == "owned":
            raise RuntimeError("Не удалось удалить правило UFW Sally")
    return {"warning": warning} if warning else {}


def handle(op: str, host: dict, args: dict):
    lab = bool(args.get("lab", False))
    if op in {"status", "restart", "credentials", "base_path", "set_path", "bot_url", "vless", "update_vless"}:
        check_host(host, lab=lab)
        if (STATE / "owner").read_text().strip() != host["id"]:
            raise RuntimeError("Сервер не принадлежит этому плану")
    if op == "status":
        return service_status(host, lab=lab, has_bot=args["has_bot"])
    if op == "restart":
        if args["xray"]:
            api("server/restartXrayService", {})
        else:
            units = ["x-ui", "caddy"]
            if host["id"] == "master":
                units.append("haproxy")
            run("systemctl", "restart", *units)
            wait_panel()
            if args["has_bot"] and not lab:
                cmd = compose_command()
                run(*cmd, "restart", "diag", "bot", cwd=BOT_DIR)
                _wait_bot_ready(cmd)
        wait_xray()
        return True
    if op == "credentials":
        api("setting/updateUser", args["form"])
        save(STATE / "configured", args["form"]["newUsername"])
        if lab:
            save(STATE / "lab.password", args["form"]["newPassword"])
        return True
    if op == "base_path":
        return _web_base_path()
    if op == "set_path":
        return set_panel_path(host, args["path"], plan=args.get("plan"), lab=lab)
    if op == "bot_url":
        return update_bot_panel_url(args["url"], lab=lab)
    if op == "vless":
        return node_vless(host)
    if op == "update_vless":
        ib = args["inbound"]
        if ib["id"] != node_vless(host)["id"]:
            raise RuntimeError("VLESS изменился")
        api(f"inbounds/update/{ib['id']}", ib)
        sync_flows(host, node_vless(host), ib)
        api("server/restartXrayService", {})
        wait_xray()
        return node_vless(host)
    if op == "dns_ready" and lab:
        check_host(host, lab=True)
        runtime = json.loads((PANEL / "bin/config.json").read_text())
        return any(o.get("tag") == "dns_out" for o in runtime["outbounds"]) and any(
            r.get("outboundTag") == "dns_out" and str(r.get("port")) == "53" for r in runtime["routing"]["rules"]
        )
    if op == "preflight":
        if os.geteuid() != 0:
            raise RuntimeError("Требуются права root")
        return {"ready": True}
    if op == "registered_existing_node":
        return registered_existing_node(args["master_ip"], args["slot"], args["db_id"])
    if op == "live_assignments":
        return live_assignments()
    if op == "attach_existing_node":
        return attach_existing_node(host, master_ip=args["master_ip"])
    if op == "confirm_existing_node":
        return confirm_existing_node(args["master_ip"], args["slot"])
    if op == "detach_existing_node":
        return detach_existing_node(host, master_ip=args["master_ip"], remove_rule=args.get("remove_rule", True))
    if op == "inspect":
        return inspect_host(host, lab=lab, has_bot=bool(args.get("has_bot")))
    if op == "packages":
        return packages(host, lab=lab, has_bot=bool(args.get("has_bot")))
    if op == "digest":
        path = CACHE / "panel.tgz"
        return path.is_file() and digest(path) == ARCHIVE_SHA
    if op == "system":
        return system(host, trusted=args["trusted"], lab=lab, has_bot=bool(args.get("has_bot")))
    if op == "update_ufw_peers":
        return update_ufw_peers(host, trusted=args["trusted"], lab=lab)
    if op == "panel":
        return panel(
            host,
            password=args.get("password"),
            master_binary_sha256=args.get("master_binary_sha256", ""),
            lab=lab,
            auto=bool(args.get("auto")),
        )
    if op == "web":
        return web(host, plan=args.get("plan"), lab=lab)
    if op == "configure_node_xray":
        return configure_node_xray(host, lab=lab)
    if op == "add_cascade_client":
        return add_cascade_client(host, client_uuid=args["client_uuid"], email=args["email"], expected=args.get("expected"))
    if op == "configure_master_subscriptions":
        return configure_master_subscriptions(args["plan"], profile=args["profile"])
    if op == "deploy_bot":
        return deploy_bot(
            bundle_b64=args["bundle_b64"],
            lab=lab,
            panel_url=args["panel_url"],
            subscription_base=args["subscription_base"],
            panel_token=args.get("panel_token", ""),
            bot_token=args.get("bot_token", ""),
            owner_id=args.get("owner_id"),
            start=bool(args.get("start", True)),
        )
    if op == "start_bot":
        return start_bot(lab=lab)
    if op == "complete":
        save(STATE / "complete", json.dumps(host, sort_keys=True))
        return True
    if op == "teardown":
        return teardown(host)
    raise ValueError("Неизвестная операция guest: " + op)
