"""Plan schema, validation, and SQLite state for Sally Deploy (prod + --lab)."""

import copy
import datetime
import ipaddress
import json
import re
import sqlite3
from contextlib import closing
from pathlib import Path
from urllib.parse import urlsplit

import templates

DECOY_THEMES = {
    "minimal": "Минимальная страница-заглушка",
    "sally": "Sally · главная страница",
    "status": "Страница статуса сервиса",
}

DEFAULT_MASTER_PORTS = {"entry": 443, "caddy": 9443, "panel": 2053, "sub": 2096}
DEFAULT_NODE_PORTS = {"vless": 443, "caddy": 8443, "panel": 2053, "hy2": 443}
INTERNAL_PANEL_PORT = 20530
CASCADE_PORT_START = 14443

DEFAULT_MASTER_BINARY_URL = (
    "https://github.com/Fikisq/sally-vpn/releases/latest/download/x-ui-linux-amd64"
)
DEFAULT_SUB_PATH = "/sub/"
DEFAULT_SUB_JSON_PATH = "/sub-json/"

_DOMAIN_RE = re.compile(
    r"^(?=.{3,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9][a-z0-9-]{0,61}[a-z0-9]$"
)
_ID_RE = re.compile(r"^[a-z][a-z0-9_-]{0,31}$")
_LOGIN_RE = re.compile(r"^[A-Za-z0-9._-]{3,48}$")
_SSH_USER_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_SECRET_KEYS = frozenset(
    {"password", "passwords", "bot_token", "panel_token", "api_token", "private_key", "github_token"}
)


def make_master(
    *,
    ip: str,
    domain: str,
    name: str = "🇷🇺 Master",
    login: str = "admin",
    site: str = "minimal",
    ssh_port: int = 22,
    subscriptions: bool = True,
    sub_path: str = DEFAULT_SUB_PATH,
    sub_json_path: str = DEFAULT_SUB_JSON_PATH,
    ports: dict | None = None,
) -> dict:
    return {
        "id": "master",
        "ip": ip,
        "domain": domain,
        "name": name,
        "login": login,
        "site": site,
        "ssh_port": ssh_port,
        "subscriptions": bool(subscriptions),
        "sub_path": sub_path,
        "sub_json_path": sub_json_path,
        "ports": {**DEFAULT_MASTER_PORTS, **(ports or {})},
    }


def make_node(
    *,
    node_id: str,
    ip: str,
    domain: str,
    name: str,
    login: str = "admin",
    site: str = "minimal",
    ssh_user: str = "root",
    ssh_port: int = 22,
    ssh_key: str = "",
    transport: str = "tcp",
    hy2: bool = False,
    cascade_domain: str = "",
    cascade_site: str = "minimal",
    cascade_port: int | None = None,
    ports: dict | None = None,
    mode: str = "managed",
    panel_base_path: str = "",
    panel_scheme: str = "https",
) -> dict:
    return {
        "id": node_id,
        "ip": ip,
        "domain": domain,
        "name": name,
        "login": login,
        "site": site,
        "ssh_user": ssh_user,
        "ssh_port": ssh_port,
        "ssh_key": ssh_key,
        "transport": transport,
        "hy2": bool(hy2),
        "cascade_domain": cascade_domain,
        "cascade_site": cascade_site,
        "cascade_port": cascade_port,
        "ports": {**DEFAULT_NODE_PORTS, **(ports or {})},
        "mode": mode,
        "panel_base_path": panel_base_path,
        "panel_scheme": panel_scheme,
    }


def is_existing_node(node: dict) -> bool:
    return node.get("mode") == "existing"


def split_nodes(nodes: list[dict]) -> tuple[list[dict], list[dict]]:
    managed = [n for n in nodes if not is_existing_node(n)]
    existing = [n for n in nodes if is_existing_node(n)]
    return managed, existing


def reserve_name(node: dict) -> str:
    stripped = re.sub(r"^(?:[\U0001F1E6-\U0001F1FF]{2}\s*)+", "", node["name"]).strip()
    return "🇷🇺 Запас " + (stripped or node["id"])


public_url = templates.public_url


def _check_port(value, label: str) -> int:
    if type(value) is not int or not 1 <= value <= 65535:
        raise ValueError(f"Некорректный порт ({label})")
    return value


def _check_domain(value: str, *, lab: bool, label: str) -> str:
    domain = str(value or "").strip().lower()
    if not _DOMAIN_RE.fullmatch(domain):
        raise ValueError(f"Некорректный домен ({label}): {value!r}")
    if lab and not domain.endswith(".sally.test"):
        raise ValueError(f"В режиме --lab допустимы только домены *.sally.test ({label})")
    if not lab and domain.endswith(".sally.test"):
        raise ValueError(f"Тестовый домен *.sally.test недопустим в боевом режиме ({label})")
    return domain


_RFC1918 = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
)


def _check_ip(value: str, *, lab: bool, label: str) -> str:
    ip = ipaddress.IPv4Address(str(value or "").strip())
    if ip.is_loopback or ip.is_multicast or ip.is_unspecified or ip.is_link_local:
        raise ValueError(f"Недопустимый IPv4 ({label}): {value}")
    if not lab and any(ip in net for net in _RFC1918):
        raise ValueError(f"Приватный IPv4 недопустим в боевом режиме ({label}): {value}")
    return str(ip)


def _check_ssh_fields(node: dict) -> None:
    if not _SSH_USER_RE.fullmatch(str(node.get("ssh_user") or "")):
        raise ValueError("Проверьте логин SSH: " + node["id"])
    _check_port(node.get("ssh_port"), f"ssh_port {node['id']}")
    key = str(node.get("ssh_key") or "")
    if key and (
        not key.startswith("/") or not key.isprintable() or "%" in key or ".." in key.split("/")
    ):
        raise ValueError("Укажите абсолютный путь к SSH-ключу на мастере: " + node["id"])


def _check_subscription_base(value: str) -> str:
    url = str(value or "").strip()
    parsed = urlsplit(url)
    host = parsed.hostname or ""
    try:
        ipaddress.ip_address(host)
    except ValueError:
        if not _DOMAIN_RE.fullmatch(host) or host.replace(".", "").isdigit():
            raise ValueError("Некорректный адрес SUBSCRIPTION_BASE") from None
    if parsed.port is not None:
        _check_port(parsed.port, "SUBSCRIPTION_BASE")
    if (
        parsed.scheme != "https"
        or parsed.netloc.endswith(":")
        or any(c.isspace() for c in url)
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError(
            "SUBSCRIPTION_BASE должен быть корректным URL https://host/... без логина, query и fragment"
        )
    return url


def _check_sub_path(value: str, label: str) -> str:
    path = str(value or "").strip()
    if not re.fullmatch(r"/[A-Za-z0-9_-]{2,48}/", path):
        raise ValueError(f"Некорректный путь подписки ({label}): {value!r}")
    return path


def _assert_no_secrets(obj) -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            if str(k).lower() in _SECRET_KEYS:
                raise ValueError(f"Недопустимое секретное поле в плане: {k}")
            _assert_no_secrets(v)
    elif isinstance(obj, list):
        for item in obj:
            _assert_no_secrets(item)


def _allocate_cascade_port(used: set[int]) -> int:
    port = CASCADE_PORT_START
    while port in used:
        port += 1
    used.add(port)
    return port


def normalize_plan(plan: dict, *, lab: bool | None = None) -> dict:
    _assert_no_secrets(plan)
    if not isinstance(plan, dict):
        raise TypeError("План должен быть словарём")
    out = copy.deepcopy(plan)
    is_lab = bool(out.get("lab", False)) if lab is None else bool(lab)
    out["version"] = 2
    out["lab"] = is_lab

    master = out.get("master")
    if not isinstance(master, dict):
        raise TypeError("В плане отсутствует секция master")
    master = {**make_master(ip="192.0.2.1", domain="master.example.com"), **master}
    master["id"] = "master"
    master["ip"] = _check_ip(master["ip"], lab=is_lab, label="master")
    master["domain"] = _check_domain(master["domain"], lab=is_lab, label="master")
    if not _LOGIN_RE.fullmatch(str(master.get("login") or "")):
        raise ValueError("Проверьте логин панели мастера")
    if not str(master.get("name") or "").strip() or len(master["name"]) > 56:
        raise ValueError("Проверьте название мастера")
    if master.get("site", "minimal") not in DECOY_THEMES:
        raise ValueError("Неизвестный шаблон сайта мастера")
    master["ssh_port"] = _check_port(master.get("ssh_port", 22), "master ssh_port")
    master["subscriptions"] = bool(master.get("subscriptions", True))
    master["sub_path"] = _check_sub_path(master.get("sub_path", DEFAULT_SUB_PATH), "sub_path")
    master["sub_json_path"] = _check_sub_path(
        master.get("sub_json_path", DEFAULT_SUB_JSON_PATH), "sub_json_path"
    )
    if master["sub_path"] == master["sub_json_path"]:
        raise ValueError("Пути подписок sub_path и sub_json_path должны различаться")

    mports_raw = master.get("ports") or {}
    mports = {k: _check_port(mports_raw.get(k, v), f"master.{k}") for k, v in DEFAULT_MASTER_PORTS.items()}
    master["ports"] = mports
    master_tcp_used = [80, INTERNAL_PANEL_PORT, master["ssh_port"], mports["entry"], mports["caddy"], mports["panel"]]
    if master["subscriptions"]:
        master_tcp_used.append(mports["sub"])
    if len(set(master_tcp_used)) != len(master_tcp_used):
        raise ValueError("Конфликт TCP-портов на мастер-ноде (проверьте порты entry/caddy/panel/sub/80/20530/SSH)")

    out["master"] = master

    raw_nodes = out.get("nodes")
    if not isinstance(raw_nodes, list):
        raise TypeError("Секция nodes должна быть списком")

    seen_ids = {"master"}
    seen_ips = {master["ip"]}
    seen_domains = {master["domain"]}
    seen_names = {master["name"]}
    used_cascade_ports = set(master_tcp_used)

    # Reserve explicitly assigned cascade ports first so existing nodes never shift.
    for raw in raw_nodes:
        if isinstance(raw, dict) and raw.get("cascade_domain") and raw.get("cascade_port") is not None:
            cp = _check_port(raw["cascade_port"], f"cascade_port {raw.get('id', '?')}")
            if cp in used_cascade_ports:
                raise ValueError(f"Конфликт локального порта каскада {cp} на мастере")
            used_cascade_ports.add(cp)

    nodes = []
    for raw in raw_nodes:
        if not isinstance(raw, dict):
            raise TypeError("Нода должна быть словарём")
        nid = str(raw.get("id") or "").strip().lower()
        if not _ID_RE.fullmatch(nid) or nid in seen_ids:
            raise ValueError(f"Недопустимый или повторяющийся ID ноды: {nid!r}")
        seen_ids.add(nid)

        node = {
            **make_node(node_id=nid, ip="198.51.100.1", domain="n.example.com", name=nid),
            **raw,
            "id": nid,
        }
        node["ip"] = _check_ip(node["ip"], lab=is_lab, label=nid)
        if node["ip"] in seen_ips:
            raise ValueError(f"Повторяющийся IPv4 ноды: {node['ip']}")
        seen_ips.add(node["ip"])

        node["domain"] = _check_domain(node["domain"], lab=is_lab, label=nid)
        if node["domain"] in seen_domains:
            raise ValueError(f"Повторяющийся домен: {node['domain']}")
        seen_domains.add(node["domain"])

        if not str(node.get("name") or "").strip() or len(node["name"]) > 56 or node["name"] in seen_names:
            raise ValueError(f"Недопустимое или повторяющееся название ноды: {node.get('name')!r}")
        seen_names.add(node["name"])

        mode = str(node.get("mode") or "managed").strip().lower()
        if mode not in ("managed", "existing"):
            raise ValueError(f"Неизвестный режим ноды {nid}: {mode!r}")
        node["mode"] = mode

        scheme = str(node.get("panel_scheme") or "https").strip().lower()
        if scheme not in ("https", "http"):
            raise ValueError(f"Неизвестная схема панели ноды {nid}: {scheme!r}")
        node["panel_scheme"] = scheme

        try:
            node["panel_base_path"] = templates.normalize_web_base_path(
                node.get("panel_base_path") or "", allow_empty=True
            )
        except ValueError as exc:
            raise ValueError(f"Некорректный webBasePath ноды {nid}: {node.get('panel_base_path')!r}") from exc
        node.pop("ufw_rule_added", None)  # Legacy flag cannot prove rule ownership.

        if not _LOGIN_RE.fullmatch(str(node.get("login") or "")):
            raise ValueError(f"Проверьте логин панели ноды {nid}")
        if node.get("site", "minimal") not in DECOY_THEMES:
            raise ValueError(f"Неизвестный шаблон сайта ноды {nid}")
        if node.get("transport") not in ("tcp", "xhttp"):
            raise ValueError(f"Неизвестный транспорт ноды {nid}: {node.get('transport')!r}")
        node["hy2"] = bool(node.get("hy2", False))
        _check_ssh_fields(node)

        nports_raw = node.get("ports") or {}
        nports = {k: _check_port(nports_raw.get(k, v), f"{nid}.{k}") for k, v in DEFAULT_NODE_PORTS.items()}
        node["ports"] = nports
        if mode == "managed":
            node_tcp_used = [80, INTERNAL_PANEL_PORT, node["ssh_port"], nports["vless"], nports["caddy"], nports["panel"]]
            if len(set(node_tcp_used)) != len(node_tcp_used):
                raise ValueError(f"Конфликт TCP-портов на ноде {nid} (проверьте порты vless/caddy/panel/80/20530/SSH)")
        elif node["ssh_port"] == nports["panel"]:
            raise ValueError(f"Конфликт порта SSH и панели на ноде {nid}")

        cascade_dom = str(node.get("cascade_domain") or "").strip().lower()
        if cascade_dom:
            cascade_dom = _check_domain(cascade_dom, lab=is_lab, label=f"cascade {nid}")
            if cascade_dom in seen_domains:
                raise ValueError(f"Повторяющийся домен каскада: {cascade_dom}")
            seen_domains.add(cascade_dom)
            if node.get("cascade_site", "minimal") not in DECOY_THEMES:
                raise ValueError(f"Неизвестный шаблон сайта каскада {nid}")
            if node.get("cascade_port") is None:
                node["cascade_port"] = _allocate_cascade_port(used_cascade_ports)
            else:
                node["cascade_port"] = int(node["cascade_port"])
        else:
            node["cascade_domain"] = ""
            node["cascade_port"] = None

        nodes.append(node)
    out["nodes"] = nodes

    raw_extra = out.get("extra_ips") or []
    if not isinstance(raw_extra, list):
        raise TypeError("extra_ips должен быть списком")
    extra_ips = sorted({_check_ip(a, lab=is_lab, label="extra_ips") for a in raw_extra} - seen_ips)
    out["extra_ips"] = extra_ips

    bot = out.get("bot")
    if bot is None:
        bot = {"host": None, "subscription_base": ""}
    if not isinstance(bot, dict):
        raise TypeError("Секция bot должна быть словарём")
    bot_host = bot.get("host")
    sub_base = str(bot.get("subscription_base") or "").strip()
    if bot_host is not None:
        if bot_host not in seen_ids:
            raise ValueError(f"Неизвестный хост бота: {bot_host!r}")
        if any(n["id"] == bot_host and is_existing_node(n) for n in nodes):
            raise ValueError(f"Нельзя разместить бота на внешней подключённой ноде: {bot_host!r}")
        if not master["subscriptions"]:
            if not sub_base:
                raise ValueError(
                    "При отключённых подписках на мастере для бота требуется внешний SUBSCRIPTION_BASE (https://...)"
                )
            sub_base = _check_subscription_base(sub_base)
        elif sub_base:
            sub_base = _check_subscription_base(sub_base)
    else:
        sub_base = ""
    out["bot"] = {"host": bot_host, "subscription_base": sub_base}

    art = out.get("artifacts") or {}
    if not isinstance(art, dict):
        raise TypeError("Секция artifacts должна быть словарём")
    sha = str(art.get("master_binary_sha256") or "").strip().lower()
    if sha and not _SHA256_RE.fullmatch(sha):
        raise ValueError("Некорректный SHA-256 бинарника Sally 3x-ui")
    out["artifacts"] = {
        "master_binary_url": str(art.get("master_binary_url") or DEFAULT_MASTER_BINARY_URL).strip(),
        "master_binary_sha256": sha,
        "master_binary_path": str(art.get("master_binary_path") or "").strip(),
    }
    return out


def cascade_local_port(plan: dict, node_id: str) -> int:
    node = next((n for n in plan["nodes"] if n["id"] == node_id), None)
    if node is None or not node.get("cascade_port"):
        raise ValueError(f"У ноды {node_id!r} нет каскада")
    return int(node["cascade_port"])


def add_node_to_plan(plan: dict, node: dict, *, lab: bool | None = None) -> dict:
    updated = copy.deepcopy(plan)
    updated["nodes"].append(copy.deepcopy(node))
    return normalize_plan(updated, lab=plan.get("lab") if lab is None else lab)


def remove_node_from_plan(plan: dict, node_id: str, *, lab: bool | None = None) -> dict:
    updated = copy.deepcopy(plan)
    before = len(updated["nodes"])
    updated["nodes"] = [n for n in updated["nodes"] if n["id"] != node_id]
    if len(updated["nodes"]) == before:
        raise ValueError(f"Нода {node_id!r} не найдена в плане")
    if (updated.get("bot") or {}).get("host") == node_id:
        updated["bot"] = {"host": None, "subscription_base": ""}
    return normalize_plan(updated, lab=plan.get("lab") if lab is None else lab)


def cluster_trusted_ips(plan: dict) -> list[str]:
    ips = {plan["master"]["ip"], *(n["ip"] for n in plan["nodes"]), *(plan.get("extra_ips") or [])}
    return sorted(ips)


class StateDB:
    """Persistent deployment state on the master node (no secrets stored)."""

    def __init__(self, path: Path):
        self.path = Path(path)

    def _connect(self) -> sqlite3.Connection:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(self.path)
        conn.execute(
            "CREATE TABLE IF NOT EXISTS runs("
            "id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, plan TEXT NOT NULL, step TEXT NOT NULL)"
        )
        conn.execute(
            "CREATE TABLE IF NOT EXISTS assignments("
            "node_id TEXT PRIMARY KEY, domain TEXT NOT NULL, ip TEXT NOT NULL, links TEXT NOT NULL)"
        )
        return conn

    def assignments(self, node):
        if not self.path.is_file():
            return []
        with closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT links FROM assignments WHERE node_id=? AND domain=? AND ip=?",
                (node["id"], node["domain"], node["ip"]),
            ).fetchone()
        return json.loads(row[0]) if row else []

    def start_run(self, plan: dict) -> int:
        _assert_no_secrets(plan)
        payload = json.dumps(plan, ensure_ascii=False)
        ts = datetime.datetime.now(datetime.UTC).isoformat()
        with closing(self._connect()) as conn:
            cur = conn.execute("INSERT INTO runs(ts, plan, step) VALUES(?, ?, ?)", (ts, payload, "start"))
            conn.commit()
            return int(cur.lastrowid)

    def record_step(self, run_id: int, step: str) -> None:
        with closing(self._connect()) as conn:
            conn.execute("UPDATE runs SET step=? WHERE id=?", (step, run_id))
            conn.commit()

    def save_plan(self, plan: dict, step: str = "ready", *, snapshot=None) -> None:
        _assert_no_secrets(plan)
        normalized = normalize_plan(plan)
        payload = json.dumps(normalized, ensure_ascii=False)
        ts = datetime.datetime.now(datetime.UTC).isoformat()
        with closing(self._connect()) as conn:
            if step == "ready":
                conn.executemany("DELETE FROM assignments WHERE node_id=?", [(n["id"],) for n in normalized["nodes"]])
            if snapshot is not None:
                node, links = snapshot
                _assert_no_secrets(links)
                conn.execute(
                    "INSERT OR REPLACE INTO assignments(node_id,domain,ip,links) VALUES(?,?,?,?)",
                    (node["id"], node["domain"], node["ip"], json.dumps(links)),
                )
            conn.execute("INSERT INTO runs(ts, plan, step) VALUES(?, ?, ?)", (ts, payload, step))
            conn.commit()

    def load_plan(self) -> dict | None:
        if not self.path.is_file():
            return None
        with closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT plan FROM runs WHERE step = 'ready' ORDER BY id DESC LIMIT 1"
            ).fetchone()
        if not row:
            return None
        return normalize_plan(json.loads(row[0]))

    def pending_removal(self):
        """The latest checkpoint is superseded by a ready plan or a cleared DB."""
        if not self.path.is_file():
            return None
        with closing(self._connect()) as conn:
            row = conn.execute("SELECT step, plan FROM runs ORDER BY id DESC LIMIT 1").fetchone()
        if row and (row[0] == "uninstall" or row[0].startswith(("remove:", "cleanup:"))):
            return row[0], normalize_plan(json.loads(row[1]))
        return None

    def clear(self) -> None:
        if not self.path.is_file():
            return
        with closing(self._connect()) as conn:
            conn.execute("DELETE FROM runs")
            conn.execute("DELETE FROM assignments")
            conn.commit()
