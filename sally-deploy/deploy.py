"""Master-side orchestrator for Sally Deploy (install, add-node, remove-node, uninstall)."""

import base64
import contextlib
import copy
import io
import json
import os
import re
import secrets
import shlex
import shutil
import ssl
import subprocess
import tarfile
import tempfile
import time
import urllib.request
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

import guest
import model
import templates

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parent
STATE_DB = model.StateDB(guest.STATE / "deploy.sqlite")
STOCK_URL = "https://github.com/MHSanaei/3x-ui/releases/download/v3.13.0/x-ui-linux-amd64.tar.gz"
LAB_KNOWN_HOSTS = "/root/.ssh/sally_lab_hosts"
PROD_KNOWN_HOSTS = str(guest.STATE / "known_hosts")

SSH_BASE = [
    "-F", "/dev/null",
    "-o", "IdentitiesOnly=yes",
    "-o", "ServerAliveInterval=8",
    "-o", "ServerAliveCountMax=3",
    "-o", "ConnectTimeout=8",
    "-o", "ClearAllForwardings=yes",
    "-o", "UpdateHostKeys=no",
]

REMOTE_RUNNER = """import json, sys, types
tpl_src, guest_src, op, host, args = json.load(sys.stdin)
tpl_mod = types.ModuleType('templates')
exec(compile(tpl_src, 'templates.py', 'exec'), tpl_mod.__dict__)
sys.modules['templates'] = tpl_mod
ns = {}
exec(compile(guest_src, 'guest.py', 'exec'), ns)
try:
    print(json.dumps({'result': ns['handle'](op, host, args)}))
except Exception as exc:
    msg = str(exc) if isinstance(exc, (ValueError, RuntimeError, OSError)) else type(exc).__name__
    print(json.dumps({'error': msg}))
"""

SOCKETS: dict[str, str] = {}


def _ssh_opts(lab: bool) -> list[str]:
    if lab:
        return [*SSH_BASE, "-o", f"UserKnownHostsFile={LAB_KNOWN_HOSTS}", "-o", "StrictHostKeyChecking=yes"]
    guest.STATE.mkdir(parents=True, exist_ok=True, mode=0o700)
    return [*SSH_BASE, "-o", f"UserKnownHostsFile={PROD_KNOWN_HOSTS}", "-o", "StrictHostKeyChecking=accept-new"]


def ssh_command(host: dict, *, lab: bool = False) -> list[str]:
    cmd = ["ssh", *_ssh_opts(lab), "-p", str(host["ssh_port"])]
    if host.get("ssh_key"):
        cmd += ["-i", host["ssh_key"], "-o", "BatchMode=yes"]
    elif host["id"] in SOCKETS:
        cmd += ["-S", SOCKETS[host["id"]], "-o", "BatchMode=yes"]
    else:
        raise ValueError(f"Нет активной SSH-сессии для {host['id']} (укажите ключ или войдите по паролю)")
    return cmd + [f"{host['ssh_user']}@{host['ip']}"]


@contextlib.contextmanager
def connections(hosts: list[dict], *, lab: bool = False):
    with contextlib.ExitStack() as stack:
        for h in hosts:
            if h["id"] == "master" or h.get("ssh_key"):
                continue
            folder = stack.enter_context(tempfile.TemporaryDirectory(dir="/run"))
            sock = folder + "/ctl"
            dest = f"{h['ssh_user']}@{h['ip']}"
            params = ["ssh", *_ssh_opts(lab), "-p", str(h["ssh_port"]), "-S", sock]
            print(f"  SSH · {h['name']} ({h['ip']}) · пароль запрашивает OpenSSH", flush=True)
            res = subprocess.run(
                [
                    *params,
                    "-MNf",
                    "-o", "PreferredAuthentications=password",
                    "-o", "NumberOfPasswordPrompts=1",
                    dest,
                ],
                check=False,
            )
            if res.returncode:
                raise RuntimeError(f"Не удалось открыть SSH-сеанс с {h['id']}")
            SOCKETS[h["id"]] = sock
            stack.callback(SOCKETS.pop, h["id"], None)
            stack.callback(subprocess.run, [*params, "-O", "exit", dest], capture_output=True, check=False)
        yield


def _remote_cmd(host: dict, command: str, *, lab: bool = False) -> list[str]:
    prefix = "" if host["ssh_user"] == "root" else "sudo -n "
    return ssh_command(host, lab=lab) + [prefix + command]


def call(host: dict, op: str, **args):
    lab = bool(args.get("lab", False))
    if host["id"] == "master":
        return guest.handle(op, host, args)
    tpl_src = (HERE / "templates.py").read_text(encoding="utf-8")
    guest_src = (HERE / "guest.py").read_text(encoding="utf-8")
    proc = subprocess.run(
        _remote_cmd(host, "python3 -I -B -c " + shlex.quote(REMOTE_RUNNER), lab=lab),
        input=json.dumps([tpl_src, guest_src, op, host, args]),
        text=True,
        capture_output=True,
        timeout=1100,
        check=False,
    )
    if proc.returncode:
        raise RuntimeError(f"{host['id']} SSH: {proc.stderr[-260:].strip()}")
    response = json.loads(proc.stdout)
    if "error" in response:
        raise RuntimeError(f"{host['id']}: {response['error']}")
    return response["result"]


def parallel(hosts: list[dict], work) -> dict:
    if not hosts:
        return {}
    out = {}
    errors = []
    with ThreadPoolExecutor(max_workers=min(4, len(hosts))) as pool:
        jobs = {pool.submit(work, h): h["id"] for h in hosts}
        for fut in as_completed(jobs):
            nid = jobs[fut]
            try:
                out[nid] = fut.result()
            except Exception as exc:  # noqa: BLE001
                errors.append(f"{nid}: {exc}")
                print(f"Ошибка на сервере {errors[-1]}", flush=True)
    if errors:
        raise RuntimeError("\n".join(errors))
    return out


_GH_LATEST_RE = re.compile(
    r"^https://github\.com/([^/]+)/([^/]+)/releases/latest/download/([^/?#]+)$"
)


def _resolve_github_asset_url(url: str, token: str) -> tuple[str, dict[str, str]]:
    headers = {"User-Agent": "sally-deploy/2"}
    match = _GH_LATEST_RE.match(url)
    if token and match:
        owner, repo, asset_name = match.groups()
        api_req = urllib.request.Request(
            f"https://api.github.com/repos/{owner}/{repo}/releases/latest",
            headers={
                "User-Agent": "sally-deploy/2",
                "Accept": "application/vnd.github+json",
                "Authorization": "Bearer " + token,
            },
        )
        with urllib.request.urlopen(api_req, timeout=30) as resp:
            release = json.load(resp)
        for asset in release.get("assets") or []:
            if asset.get("name") == asset_name and asset.get("url"):
                headers["Authorization"] = "Bearer " + token
                headers["Accept"] = "application/octet-stream"
                return asset["url"], headers
        raise ValueError(f"Ассет {asset_name} не найден в последнем релизе {owner}/{repo}")
    if token:
        headers["Authorization"] = "Bearer " + token
    return url, headers


def _download(url: str, dest: Path, *, token: str = "") -> None:
    resolved_url, headers = _resolve_github_asset_url(url, token)
    req = urllib.request.Request(resolved_url, headers=headers)
    dest.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=dest.parent, delete=False) as tmp:
        tmp_path = Path(tmp.name)
        try:
            with urllib.request.urlopen(req, timeout=180) as resp:
                shutil.copyfileobj(resp, tmp)
        except Exception:
            tmp_path.unlink(missing_ok=True)
            raise
    os.replace(tmp_path, dest)


def _fetch_sha256_sidecar(url: str, *, token: str = "") -> str:
    try:
        resolved_url, headers = _resolve_github_asset_url(url + ".sha256", token)
        req = urllib.request.Request(resolved_url, headers=headers)
        with urllib.request.urlopen(req, timeout=30) as resp:
            text = resp.read(256).decode("utf-8", errors="replace").strip()
    except (OSError, ValueError):
        return ""
    match = re.search(r"\b([0-9a-fA-F]{64})\b", text)
    return match[1].lower() if match else ""


def ensure_artifacts(plan: dict, *, include_master: bool = True) -> dict:
    guest.CACHE.mkdir(parents=True, exist_ok=True, mode=0o700)
    stock = guest.CACHE / "panel.tgz"
    if not stock.is_file() or guest.digest(stock) != guest.ARCHIVE_SHA:
        _download(STOCK_URL, stock)
        if guest.digest(stock) != guest.ARCHIVE_SHA:
            stock.unlink(missing_ok=True)
            raise ValueError("Контрольная сумма штатной 3x-ui 3.13.0 не совпала")

    if not include_master:
        return {"master_binary_sha256": ""}

    art = plan.get("artifacts") or {}
    expected_sha = str(art.get("master_binary_sha256") or "").strip().lower()
    local_path = str(art.get("master_binary_path") or "").strip()
    url = str(art.get("master_binary_url") or model.DEFAULT_MASTER_BINARY_URL).strip()
    cached_master = guest.CACHE / "x-ui-sally"
    token = os.environ.get("GITHUB_TOKEN", "").strip()

    if local_path:
        src = Path(local_path)
        if not src.is_file():
            raise ValueError(f"Локальный бинарник Sally 3x-ui не найден: {local_path}")
        actual_sha = guest.digest(src)
        if expected_sha and actual_sha != expected_sha:
            raise ValueError(f"SHA-256 бинарника Sally 3x-ui не совпал ({actual_sha})")
        if src.resolve() != cached_master.resolve():
            shutil.copyfile(src, cached_master)
        return {"master_binary_sha256": actual_sha}

    if not expected_sha:
        expected_sha = _fetch_sha256_sidecar(url, token=token)
    if not plan.get("lab") and not expected_sha:
        raise ValueError(
            "В боевом режиме требуется SHA-256 бинарника Sally 3x-ui (укажите вручную или приложите .sha256 к релизу)"
        )

    if cached_master.is_file():
        actual_sha = guest.digest(cached_master)
        if not expected_sha or actual_sha == expected_sha:
            return {"master_binary_sha256": actual_sha}

    _download(url, cached_master, token=token)
    actual_sha = guest.digest(cached_master)
    if expected_sha and actual_sha != expected_sha:
        cached_master.unlink(missing_ok=True)
        raise ValueError(f"SHA-256 скачанного бинарника Sally 3x-ui не совпал ({actual_sha})")
    return {"master_binary_sha256": actual_sha}


def _push_stock_archive(host: dict, *, lab: bool = False) -> None:
    if call(host, "digest", lab=lab):
        return
    stock = guest.CACHE / "panel.tgz"
    with stock.open("rb") as src:
        sent = subprocess.run(
            _remote_cmd(host, f"dd status=none of={guest.CACHE / 'panel.tgz'}", lab=lab),
            stdin=src,
            capture_output=True,
            timeout=240,
            check=False,
        )
    if sent.returncode or not call(host, "digest", lab=lab):
        raise RuntimeError(f"Не удалось передать архив 3x-ui на ноду {host['id']}")


def package_bot_bundle(repo_root: Path = REPO_ROOT) -> bytes:
    """Package allowlisted vps_bot files from the parent sally-vpn checkout."""
    repo_root = Path(repo_root)
    if not (repo_root / "compose.yaml").is_file():
        raise ValueError(
            f"Не найден compose.yaml в {repo_root} — запускайте установщик из клона sally-vpn"
        )
    files = [
        "compose.yaml",
        "pyproject.toml",
        "uv.lock",
        "deploy/Dockerfile",
        "alembic.ini",
        ".dockerignore",
        "deploy/diag/Dockerfile",
        "deploy/diag/worker.py",
        "deploy/diag/sally-export-outbounds.py",
        "deploy/diag/sally-export-outbounds.path",
        "deploy/diag/sally-export-outbounds.service",
    ]
    for sub in ("src/vps_bot", "migrations", "migrations/versions"):
        folder = repo_root / sub
        if folder.is_dir():
            for py in sorted(folder.glob("*.py")):
                files.append(f"{sub}/{py.name}")

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for rel in files:
            full = repo_root / rel
            if full.is_file():
                tf.add(full, arcname=rel)
    return buf.getvalue()


def _install_lab_ca_bundle(pem_chunks: list[str]) -> None:
    chunks = [p.strip() for p in pem_chunks if p and p.strip()]
    if not chunks:
        return
    existing = guest.STATE / "ca.pem"
    source = existing if existing.is_file() else Path("/etc/ssl/certs/ca-certificates.crt")
    bundle = source.read_text(encoding="utf-8") if source.is_file() else ""
    for pem in chunks:
        ssl.PEM_cert_to_DER_cert(pem)
        if pem not in bundle:
            bundle = bundle.rstrip() + "\n\n" + pem + "\n"
    changed = guest.save(existing, bundle)
    unit = guest.SYSTEMD_DIR / "x-ui.service.d" / "20-sally.conf"
    if guest.save(unit, f"[Service]\nEnvironment=SSL_CERT_FILE={existing}\n", 0o644):
        guest.run("systemctl", "daemon-reload")
        changed = True
    if changed:
        guest.run("systemctl", "restart", "x-ui")
        guest.wait_panel()


def _find_node(node):
    matches = [
        row for row in guest.api("nodes/list") or []
        if row.get("name") == node["id"] or row.get("address") == node["domain"]
    ]
    if not matches:
        return None
    row = matches[0]
    if len(matches) != 1 or row.get("name") != node["id"] or row.get("address") != node["domain"]:
        raise RuntimeError(f"Конфликт ID и домена ноды {node['id']} на мастере")
    return row


def _register_node(node: dict, sync_token: str, *, lab: bool, path: str = "/") -> int:
    existing = _find_node(node)
    payload = {
        "name": node["id"],
        "remark": node["name"],
        "scheme": node.get("panel_scheme") or "https",
        "address": node["domain"],
        "port": node["ports"]["panel"],
        "basePath": path,
        "apiToken": sync_token,
        "enable": True,
        "allowPrivateAddress": bool(lab),
        "tlsVerifyMode": "verify",
        "inboundSyncMode": "all",
    }
    if existing is None:
        created = guest.api("nodes/add", payload)
        return int(created["id"])
    # An update pushes the master configuration, so repair mirrors first on retry.
    _restore_assignments(node, existing["id"], lab=lab)
    guest.api(f"nodes/update/{existing['id']}", payload)
    return int(existing["id"])


def _wait_nodes_online(node_ids: dict[str, int]) -> None:
    if not node_ids:
        return
    wanted = set(node_ids.values())
    for _ in range(35):
        nodes = guest.api("nodes/list") or []
        ready = {n["id"] for n in nodes if n.get("status") == "online"}
        if wanted <= ready:
            return
        time.sleep(2)
    raise RuntimeError("Ноды 3x-ui не перешли в статус online")


def _master_x25519() -> tuple[str, str]:
    out = guest.run(str(guest.PANEL / "bin/xray-linux-amd64"), "x25519")
    priv = re.search(r"(?:PrivateKey|Private key):\s*(\S+)", out)
    pub = re.search(r"(?:Password(?:\s*\(PublicKey\))?|PublicKey|Public key):\s*(\S+)", out)
    if not priv or not pub:
        raise RuntimeError("Не удалось сгенерировать ключи X25519 на мастере")
    return priv[1], pub[1]


def _ensure_host(inbound_id: int, remark: str, domain: str, port: int, sni: str) -> int:
    active = guest.api("hosts/raw") or []
    old = next(
        (x for x in active if x.get("inboundId") == inbound_id and x.get("address") == domain),
        None,
    )
    if old is not None:
        return int(old["id"])
    created = guest.api(
        "hosts/add",
        {
            "inboundIds": [inbound_id],
            "remark": remark,
            "hosts": [domain],
            "port": port,
            "security": "same",
            "sni": sni,
            "isDisabled": False,
        },
    )
    if isinstance(created, dict) and "id" in created:
        return int(created["id"])
    refreshed = guest.api("hosts/raw") or []
    found = next(
        (x for x in refreshed if x.get("inboundId") == inbound_id and x.get("address") == domain),
        None,
    )
    return int(found["id"]) if found else 0


def _ensure_node_inbounds_on_master(node: dict, node_db_id: int) -> dict:
    """Wait for master to import node's local inbounds (via nodes/probe) and register direct Hosts."""
    vless_ib = None
    hy2_ib = None
    want_hy2 = bool(node.get("hy2"))
    probe_error = ""
    for attempt in range(15):
        inbounds = guest.api("inbounds/list") or []
        vless_ib = next(
            (
                ib
                for ib in inbounds
                if ib.get("nodeId") == node_db_id
                and ib.get("protocol") == "vless"
                and ib.get("port") == node["ports"]["vless"]
            ),
            None,
        )
        hy2_ib = (
            next(
                (
                    ib
                    for ib in inbounds
                    if ib.get("nodeId") == node_db_id
                    and ib.get("protocol") == "hysteria"
                    and ib.get("port") == node["ports"]["hy2"]
                ),
                None,
            )
            if want_hy2
            else None
        )
        if vless_ib is not None and (not want_hy2 or hy2_ib is not None):
            break
        if attempt == 0:
            try:
                guest.api(f"nodes/probe/{node_db_id}", {})
            except (RuntimeError, OSError) as exc:
                probe_error = str(exc)
        time.sleep(1)

    if vless_ib is None:
        detail = f" ({probe_error})" if probe_error else ""
        raise RuntimeError(f"Мастер не получил VLESS-инбаунд ноды {node['id']}{detail}")
    if want_hy2 and hy2_ib is None:
        detail = f" ({probe_error})" if probe_error else ""
        raise RuntimeError(f"Мастер не получил HY2-инбаунд ноды {node['id']}{detail}")

    _ensure_host(vless_ib["id"], node["name"], node["domain"], node["ports"]["vless"], node["domain"])
    if hy2_ib is not None:
        _ensure_host(
            hy2_ib["id"],
            node["name"] + " Игры",
            node["domain"],
            node["ports"]["hy2"],
            node["domain"],
        )
    return {"vless_id": vless_ib["id"], "hy2_id": hy2_ib["id"] if hy2_ib else None}


def _cascade_identity(node, mirror_id, *, lab):
    email = f"sally-cascade-{node['id']}"
    record = guest.find_service_client(email)
    expected = guest.service_uuid(record, email) if record else None
    local = call(node, "add_cascade_client", client_uuid=str(uuid.uuid4()), email=email, expected=expected, lab=lab)
    # First installation: allow the panel to import the client from the node.
    for _ in range(30):
        record = guest.find_service_client(email)
        if record:
            break
        time.sleep(1)
    if not record:
        raise RuntimeError(f"Мастер не импортировал служебного клиента {email}")
    identity = guest.service_uuid(record, email)
    if identity != local["uuid"]:
        raise RuntimeError(f"UUID {email} не совпадает на мастере и ноде")
    if mirror_id not in record["inboundIds"]:
        guest.attach_client(email, mirror_id)
    return identity


def _sync_master_cascades(
    plan: dict,
    node_xray_map: dict[str, dict],
    *,
    replace_all: bool = True,
) -> None:
    master = plan["master"]
    lab = bool(plan.get("lab"))
    existing = guest.api("inbounds/list") or []
    cascades_cfg = []

    for node in plan["nodes"]:
        cdom = node.get("cascade_domain")
        cport = node.get("cascade_port")
        if not cdom or not cport:
            continue
        nx = node_xray_map.get(node["id"])
        if not nx:
            continue
        client_uuid = _cascade_identity(node, nx["mirror_id"], lab=lab)

        remark = model.reserve_name(node)
        ib = next(
            (x for x in existing if x.get("nodeId") is None and x.get("port") == cport),
            None,
        )
        if ib is None:
            priv, pub = _master_x25519()
            short_ids = [secrets.token_hex(4), secrets.token_hex(8)]
            payload = templates.build_cascade_inbound(
                master,
                node,
                private_key=priv,
                public_key=pub,
                short_ids=short_ids,
                remark=remark,
            )
            ib = guest.api("inbounds/add", payload)
        inbound_tag = ib.get("tag") or f"in-{cport}-tcp"
        _ensure_host(ib["id"], remark, cdom, master["ports"]["entry"], cdom)

        outbound = templates.build_cascade_outbound(
            node,
            client_uuid=client_uuid,
            public_key=nx["public_key"],
            short_id=nx["short_id"],
            xhttp_path=nx.get("xhttp_path", ""),
        )
        cascades_cfg.append({"node_id": node["id"], "inbound_tag": inbound_tag, "outbound": outbound})

    tpl, test_url = guest.read_xray()
    merged = templates.merge_master_xray_cascades(tpl, cascades_cfg, replace_all=replace_all)
    guest.write_xray(merged, test_url)


def _load_sally_profile_meta() -> dict:
    path = guest.STATE / "sally_profile.json"
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _save_sally_profile_meta(meta: dict | None) -> None:
    path = guest.STATE / "sally_profile.json"
    if meta is None:
        path.unlink(missing_ok=True)
        return
    if guest.STATE.is_dir():
        guest.save(path, json.dumps(meta, ensure_ascii=False))


def sync_sally_failover_profile(plan: dict) -> dict | None:
    """Create or update the default Sally Failover profile (HY2 last in primary, cascades in reserve)."""
    data = guest.api("sub-balancers/sally/data") or {}
    hosts = data.get("hosts") or []
    profiles = data.get("profiles") or []

    direct_domains = {n["domain"]: n for n in plan["nodes"]}
    cascade_domains = {n["cascade_domain"]: n for n in plan["nodes"] if n.get("cascade_domain")}

    primary_vless = []
    primary_hy2 = []
    reserve = []

    for h in hosts:
        if h.get("kind") != "host":
            continue
        addr = str(h.get("address") or "").lower()
        hid = int(h["id"])
        if addr in cascade_domains:
            reserve.append(hid)
        elif addr in direct_domains:
            remark = str(h.get("remark") or "")
            if "Игры" in remark or "hysteria" in remark.lower():
                primary_hy2.append(hid)
            else:
                primary_vless.append(hid)

    primary = primary_vless + primary_hy2
    meta = _load_sally_profile_meta()
    saved_id = meta.get("id")
    existing = next((p for p in profiles if saved_id and p.get("id") == saved_id), None)
    if existing is None:
        existing = next((p for p in profiles if p.get("remark") == "Автовыбор"), None)

    if not primary or len(primary) + len(reserve) < 2:
        if existing:
            if not primary:
                guest.api(
                    "sub-balancers/sally/remove",
                    {"id": existing["id"], "revision": existing["revision"]},
                )
                _save_sally_profile_meta(None)
            elif existing.get("enabled"):
                # The panel requires two endpoints even for disabled profiles.
                guest.api("sub-balancers/sally/save", {**existing, "enabled": False})
                _save_sally_profile_meta({"id": existing["id"], "auto_disabled": True})
        return None

    if existing is None or existing.get("enabled"):
        enabled = True
    else:
        # Re-enable automatically only if sally-deploy itself disabled it earlier.
        enabled = bool(meta.get("auto_disabled"))

    payload = {
        "id": existing["id"] if existing else 0,
        "remark": existing.get("remark") or "Автовыбор" if existing else "Автовыбор",
        "enabled": enabled,
        "sortOrder": existing.get("sortOrder", 1) if existing else 1,
        "strategy": "failover",
        "primary": primary,
        "reserve": reserve,
        "clients": existing.get("clients", []) if existing else [],
        "revision": existing.get("revision", 0) if existing else 0,
    }
    saved = guest.api("sub-balancers/sally/save", payload)
    profile_id = (
        saved["id"]
        if isinstance(saved, dict) and isinstance(saved.get("id"), int) and saved["id"] > 0
        else (existing["id"] if existing else None)
    )
    if profile_id:
        _save_sally_profile_meta({"id": profile_id, "auto_disabled": False})
    return saved


def _deploy_bot_if_enabled(
    plan: dict,
    *,
    bot_secrets: dict | None,
    web_base_path: str,
    panel_token: str = "",
    start: bool = True,
) -> dict | None:
    bot_cfg = plan.get("bot") or {}
    bot_host_id = bot_cfg.get("host")
    if not bot_host_id:
        return None
    lab = bool(plan.get("lab"))
    master = plan["master"]
    target = master if bot_host_id == "master" else next(n for n in plan["nodes"] if n["id"] == bot_host_id)
    if (REPO_ROOT / "compose.yaml").is_file():
        bundle_bytes = package_bot_bundle(REPO_ROOT)
    elif lab and (guest.CACHE / "bot.tgz").is_file():
        bundle_bytes = (guest.CACHE / "bot.tgz").read_bytes()
    else:
        bundle_bytes = package_bot_bundle(REPO_ROOT)
    bundle_b64 = base64.b64encode(bundle_bytes).decode("ascii")
    sub_base = (
        bot_cfg.get("subscription_base")
        or model.public_url(master["domain"], master["ports"]["entry"], master["sub_path"])
    )
    panel_url = model.public_url(master["domain"], master["ports"]["panel"], web_base_path)
    args = {
        "bundle_b64": bundle_b64,
        "lab": lab,
        "panel_url": panel_url,
        "subscription_base": sub_base,
        "start": start,
    }
    if not lab:
        if not bot_secrets:
            raise ValueError("Для боевого запуска бота требуются BOT_TOKEN и OWNER_ID")
        args["panel_token"] = panel_token or guest.create_bot_api_token()
        args["bot_token"] = bot_secrets["bot_token"]
        args["owner_id"] = int(bot_secrets["owner_id"])
    call(target, "deploy_bot", **args)
    return target


def _attach_existing(node, master_ip, lab):
    info = call(node, "attach_existing_node", master_ip=master_ip, lab=lab)
    if info.get("warning"):
        print(f"  Внимание ({node['id']}): {info['warning']}", flush=True)
    node["panel_base_path"] = info["web_base_path"]
    return info


def _register_existing(node, master_ip, lab, info):
    if "db_id" in info:
        if node_record(node)["id"] != info["db_id"]:
            raise RuntimeError("Изменилась запись ноды во время регистрации")
        return info["db_id"]
    db_id = _register_node(node, info["node_sync_token"], lab=lab, path=info["web_base_path"])
    call(node, "registered_existing_node", master_ip=master_ip, slot=info["slot"], db_id=db_id, lab=lab)
    return db_id


def _confirm_existing(node, master_ip, lab, db_id, info):
    probe_node(db_id)
    _restore_assignments(node, db_id, lab=lab)
    res = call(node, "confirm_existing_node", master_ip=master_ip, lab=lab, slot=info["slot"])
    if isinstance(res, dict) and res.get("warning"):
        print(f"  Внимание ({node['id']}): {res['warning']}", flush=True)


def install(
    plan: dict,
    *,
    passwords: dict[str, str],
    bot_secrets: dict | None = None,
    auto: bool = False,
) -> dict:
    plan = model.normalize_plan(plan)
    lab = bool(plan["lab"])
    master = plan["master"]
    nodes = plan["nodes"]
    managed_nodes, existing_nodes = model.split_nodes(nodes)
    managed_hosts = [master, *managed_nodes]
    bot_host_id = (plan.get("bot") or {}).get("host")
    trusted = model.cluster_trusted_ips(plan)

    with connections(nodes, lab=lab):
        run_id = STATE_DB.start_run(plan)
        STATE_DB.record_step(run_id, "artifacts")
        art = ensure_artifacts(plan)

        STATE_DB.record_step(run_id, "packages_and_ufw")
        parallel(managed_hosts, lambda h: call(h, "packages", lab=lab, has_bot=(bot_host_id == h["id"])))
        parallel(managed_nodes, lambda n: _push_stock_archive(n, lab=lab))
        parallel(managed_hosts, lambda h: call(h, "system", trusted=trusted, lab=lab, has_bot=(bot_host_id == h["id"])))

        STATE_DB.record_step(run_id, "panels_and_web")
        panels = parallel(managed_hosts, lambda h: call(
            h, "panel", password=passwords.get(h["id"]), lab=lab, auto=auto,
            master_binary_sha256=art["master_binary_sha256"] if h is master else "",
        ))
        webs = parallel(managed_hosts, lambda h: call(h, "web", plan=plan if h is master else None, lab=lab))
        if lab:
            _install_lab_ca_bundle([w.get("ca", "") for w in webs.values()])

        profile = json.loads((HERE / "assets" / "profile.json").read_text(encoding="utf-8"))
        call(master, "configure_master_subscriptions", plan=plan, profile=profile, lab=lab)

        STATE_DB.record_step(run_id, "nodes_xray_and_bot")
        bot_panel_token = guest.create_bot_api_token() if (bot_host_id and not lab) else ""
        with ThreadPoolExecutor(max_workers=1) as pool:
            bot_build = pool.submit(
                _deploy_bot_if_enabled,
                plan,
                bot_secrets=bot_secrets,
                web_base_path=panels["master"]["web_base_path"],
                panel_token=bot_panel_token,
                start=False,
            )
            try:
                node_xray = parallel(managed_nodes, lambda n: call(n, "configure_node_xray", lab=lab))
                attached = parallel(existing_nodes, lambda n: _attach_existing(n, master["ip"], lab))
                node_db_ids = {
                    n["id"]: _register_node(n, panels[n["id"]]["node_sync_token"], lab=lab, path=panels[n["id"]].get("web_base_path", "/"))
                    for n in managed_nodes
                }
                for n in existing_nodes:
                    info = attached[n["id"]]
                    node_db_ids[n["id"]] = _register_existing(n, master["ip"], lab, info)
                _wait_nodes_online(node_db_ids)
                for n in managed_nodes:
                    mirrors = _ensure_node_inbounds_on_master(n, node_db_ids[n["id"]])
                    node_xray[n["id"]]["mirror_id"] = mirrors["vless_id"]
                    _restore_assignments(n, node_db_ids[n["id"]], lab=lab)
                for n in existing_nodes:
                    _confirm_existing(n, master["ip"], lab, node_db_ids[n["id"]], attached[n["id"]])

                STATE_DB.record_step(run_id, "cascades_and_failover")
                _sync_master_cascades(plan, node_xray)
                sync_sally_failover_profile(plan)
            except Exception as exc:
                if bot_host_id and not bot_build.done():
                    print(f"Ошибка настройки инфраструктуры — {exc}. Ожидаю завершения сборки бота без запуска.", flush=True)
                raise

            bot_target = bot_build.result()
        if bot_target is not None:
            call(bot_target, "start_bot", lab=lab)

        parallel(managed_hosts, lambda h: call(h, "complete", lab=lab))
        STATE_DB.save_plan(plan, step="ready")
    return plan


def add_node(
    plan: dict,
    node: dict,
    *,
    password: str | None = None,
    auto: bool = False,
) -> dict:
    updated = model.add_node_to_plan(plan, node)
    lab = bool(updated["lab"])
    master = updated["master"]
    added = next(n for n in updated["nodes"] if n["id"] == node["id"])
    other_managed, _ = model.split_nodes([n for n in updated["nodes"] if n["id"] != added["id"]])
    managed_peers = [master, *other_managed]
    ssh_nodes = [added, *other_managed]
    trusted = model.cluster_trusted_ips(updated)

    if model.is_existing_node(added):
        with connections(ssh_nodes, lab=lab):
            info = _attach_existing(added, master["ip"], lab)
            parallel(managed_peers, lambda h: call(h, "update_ufw_peers", trusted=trusted, lab=lab))
            node_db_id = _register_existing(added, master["ip"], lab, info)
            _wait_nodes_online({added["id"]: node_db_id})
            _confirm_existing(added, master["ip"], lab, node_db_id, info)
            sync_sally_failover_profile(updated)
            STATE_DB.save_plan(updated, step="ready")
        return updated

    with connections(ssh_nodes, lab=lab):
        ensure_artifacts(updated, include_master=False)
        call(added, "packages", lab=lab, has_bot=False)
        _push_stock_archive(added, lab=lab)
        call(added, "system", trusted=trusted, lab=lab, has_bot=False)

        panel_res = call(added, "panel", password=password, lab=lab, auto=auto)
        web_res = call(added, "web", lab=lab)
        if lab and web_res.get("ca"):
            _install_lab_ca_bundle([web_res["ca"]])

        parallel(managed_peers, lambda h: call(h, "update_ufw_peers", trusted=trusted, lab=lab))

        node_xray = call(added, "configure_node_xray", lab=lab)
        node_db_id = _register_node(added, panel_res["node_sync_token"], lab=lab, path=panel_res.get("web_base_path", "/"))
        _wait_nodes_online({added["id"]: node_db_id})
        mirrors = _ensure_node_inbounds_on_master(added, node_db_id)
        _restore_assignments(added, node_db_id, lab=lab)

        if added.get("cascade_domain"):
            node_xray["mirror_id"] = mirrors["vless_id"]
            call(master, "web", plan=updated, lab=lab)
            _sync_master_cascades(updated, {added["id"]: node_xray}, replace_all=False)

        sync_sally_failover_profile(updated)
        call(added, "complete", lab=lab)
        STATE_DB.save_plan(updated, step="ready")
    return updated


def _binding_key(ib):
    # The master prefixes duplicate remote tags with the current panel node ID.
    tag = ib["tag"].removeprefix(f"n{ib['nodeId']}-")
    return {"tag": tag, "protocol": ib["protocol"], "port": ib["port"]}


def _snapshot_assignments(node_id):
    links = []
    records = {}
    for ib in guest.api("inbounds/list") or []:
        if ib.get("nodeId") != node_id:
            continue
        for member in (ib.get("settings") or {}).get("clients", []):
            email = member["email"]
            if email not in records:
                records[email] = guest.get_client(email)
            record = records[email]
            client = record["client"]
            if client["email"] != email or ib["id"] not in record["inboundIds"]:
                raise RuntimeError("Назначения изменились во время чтения. Повторите отсоединение.")
            links.append({
                **_binding_key(ib), "inbound_id": ib["id"], "client_id": client["id"],
                "email": email, "enabled": bool(client["enable"] and ib.get("enable", True)),
                "fingerprint": guest.client_fingerprint(client, ib["protocol"]),
            })
    return links


def _restore_assignments(node, db_id, *, lab):
    saved = STATE_DB.assignments(node)
    if not saved:
        return

    def key(row):
        return row["tag"], row["protocol"], row["port"]

    live = call(node, "live_assignments", lab=lab)
    valid = {(key(r), r["email"], r["fingerprint"]) for r in live if r["fingerprint"]}
    candidates = [r for r in saved if r["enabled"] and (key(r), r["email"], r["fingerprint"]) in valid]
    if not candidates:
        return
    for _ in range(30):
        mirrors = {}
        for ib in guest.api("inbounds/list") or []:
            if ib.get("nodeId") == db_id:
                identity = key(_binding_key(ib))
                if identity in mirrors:
                    raise RuntimeError("Неоднозначный инбаунд после синхронизации")
                mirrors[identity] = ib
        if all(key(r) in mirrors for r in candidates):
            break
        time.sleep(1)
    else:
        raise RuntimeError("Мастер ещё не импортировал нужный инбаунд. Повторите подключение.")

    for row in candidates:
        mirror = mirrors[key(row)]
        if not mirror.get("enable", True):
            continue
        record = guest.find_service_client(row["email"])
        if record is None:
            continue
        client = record["client"]
        if (client["id"] == row["client_id"] and client["email"] == row["email"]
                and client["enable"] and mirror["id"] not in record["inboundIds"]
                and guest.client_fingerprint(client, row["protocol"]) == row["fingerprint"]):
            guest.attach_client(row["email"], mirror["id"])


def _detach_existing(host, master_ip, lab, remove_rule=True):
    result = call(host, "detach_existing_node", master_ip=master_ip, remove_rule=remove_rule, lab=lab)
    if result and result.get("warning"):
        raise RuntimeError(f"{host['id']}: {result['warning']}. Повторите удаление после устранения ошибки.")


def remove_node(plan: dict, node_id: str, *, wipe_host: bool = False, force_local: bool = False) -> dict:
    checkpoint = STATE_DB.pending_removal()
    suffix = f"{node_id}:{int(wipe_host)}"
    cleaning = False
    if checkpoint:
        step, plan = checkpoint
        if force_local:
            if not step.startswith((f"remove:{node_id}:", f"cleanup:{node_id}:")):
                raise RuntimeError("Сначала завершите начатое удаление")
        elif step not in ("remove:" + suffix, "cleanup:" + suffix):
            raise RuntimeError("Сначала завершите начатое удаление")
        cleaning = step.startswith("cleanup:")
    target = next((n for n in plan["nodes"] if n["id"] == node_id), None)
    if target is None:
        raise ValueError(f"Нода {node_id!r} не найдена в плане")
    updated = model.remove_node_from_plan(plan, node_id)
    lab = bool(updated["lab"])
    master = updated["master"]
    remaining_managed, _ = model.split_nodes(updated["nodes"])

    remote_cleanup = (not force_local) and (wipe_host or model.is_existing_node(target))
    ssh_targets = [] if cleaning else remaining_managed.copy()
    if remote_cleanup:
        ssh_targets.append(target)
    with connections(ssh_targets, lab=lab):
        node_rec = None if cleaning else _find_node(target)
        if ssh_targets:
            parallel(ssh_targets, lambda h: call(h, "preflight", lab=lab))
        if not cleaning:
            preserve = model.is_existing_node(target) or not wipe_host or force_local
            if not checkpoint:
                links = _snapshot_assignments(node_rec["id"]) if node_rec and preserve else []
                STATE_DB.save_plan(plan, step="remove:" + suffix, snapshot=(target, links))
            _remove_from_master(target, node_rec, updated, preserve)
            if remote_cleanup:
                STATE_DB.save_plan(plan, step="cleanup:" + suffix)
        if remote_cleanup:
            if model.is_existing_node(target):
                _detach_existing(target, master["ip"], lab, wipe_host)
            elif wipe_host:
                call(target, "teardown", lab=lab)
        STATE_DB.save_plan(updated)
    return updated


def _remove_from_master(target, node_rec, updated, preserve):
    node_id = target["id"]
    master, lab = updated["master"], updated["lab"]
    managed, _ = model.split_nodes(updated["nodes"])
    trusted = model.cluster_trusted_ips(updated)
    sync_sally_failover_profile(updated)
    if node_rec and preserve:
        # Disable remote pushes before deleting local mirrors. 3x-ui cascades
        # Host deletion by inbound ID, including shared-domain configurations.
        guest.api(f"nodes/setEnable/{node_rec['id']}", {"enable": False})
    inbounds = guest.api("inbounds/list") or []
    if target.get("cascade_port"):
        for ib in inbounds:
            if ib.get("nodeId") is None and ib.get("port") == target["cascade_port"]:
                guest.api(f"inbounds/del/{ib['id']}", {})
        tpl, test_url = guest.read_xray()
        tag = f"cascade-{node_id}"
        tpl["outbounds"] = [o for o in (tpl.get("outbounds") or []) if o.get("tag") != tag]
        routing = dict(tpl.get("routing") or {})
        routing["rules"] = [r for r in (routing.get("rules") or []) if r.get("outboundTag") != tag]
        tpl["routing"] = routing
        guest.write_xray(tpl, test_url)

    if node_rec is not None:
        for ib in inbounds:
            if ib.get("nodeId") == node_rec["id"]:
                guest.api(f"inbounds/del/{ib['id']}", {})
        guest.api(f"nodes/del/{node_rec['id']}", {})

    # Rebuild master Caddy/HAProxy without removed cascade and update UFW peers.
    call(master, "web", plan=updated, lab=lab)
    parallel([master, *managed], lambda h: call(h, "update_ufw_peers", trusted=trusted, lab=lab))


def uninstall(plan: dict, *, force_local: bool = False) -> None:
    checkpoint = STATE_DB.pending_removal()
    if checkpoint:
        step, plan = checkpoint
        if step != "uninstall":
            raise RuntimeError("Сначала завершите удаление ноды")
    lab, master = plan["lab"], plan["master"]
    managed, external = model.split_nodes(plan["nodes"])
    if force_local:
        STATE_DB.save_plan(plan, step="uninstall")
        for host in external + managed:
            try:
                with connections([host], lab=lab):
                    if model.is_existing_node(host):
                        _detach_existing(host, master["ip"], lab)
                    else:
                        call(host, "teardown", lab=lab)
            except (RuntimeError, OSError) as exc:
                print(f"  Пропущена недоступная нода {host['id']}: {exc}", flush=True)
            plan = model.remove_node_from_plan(plan, host["id"])
            STATE_DB.save_plan(plan, step="uninstall")
        call(master, "teardown", lab=lab)
        STATE_DB.clear()
        return
    with connections(plan["nodes"], lab=lab):
        parallel(plan["nodes"], lambda h: call(h, "preflight", lab=lab))
        STATE_DB.save_plan(plan, step="uninstall")
        for host in external + managed:
            if model.is_existing_node(host):
                _detach_existing(host, master["ip"], lab)
            else:
                call(host, "teardown", lab=lab)
            plan = model.remove_node_from_plan(plan, host["id"])
            STATE_DB.save_plan(plan, step="uninstall")
        call(master, "teardown", lab=lab)
    STATE_DB.clear()


def node_record(node):
    record = _find_node(node)
    if record:
        return record
    raise RuntimeError("Нода не найдена на мастере")


def update_panel_credentials(plan, hosts, login, password, current):
    lab = plan["lab"]
    for host in hosts:
        candidate = copy.deepcopy(plan)
        target = next(h for h in [candidate["master"], *candidate["nodes"]] if h["id"] == host["id"])
        with connections([host], lab=lab):
            old_login, old, otp = current(host)
            target["login"] = login or old_login
            model.normalize_plan(candidate)
            call(host, "credentials", lab=lab, form={
                "oldUsername": old_login, "oldPassword": old, "twoFactorCode": otp,
                "newUsername": target["login"], "newPassword": password or old,
            })
        host["login"] = target["login"]
        STATE_DB.save_plan(plan)
        print(f"  {host['id']} · данные обновлены")


def reset_path(plan, host):
    lab = plan["lab"]
    master = host["id"] == "master"
    bot_id = plan["bot"]["host"] if master else None
    bot = next((h for h in [plan["master"], *plan["nodes"]] if h["id"] == bot_id), None)
    peers = [host, bot] if bot and bot != host else [host]
    record = None if master else node_record(host)
    with connections(peers, lab=lab):
        old = call(host, "base_path", lab=lab)
        new = "/" + secrets.token_hex(8) + "/"

        def apply(path):
            call(host, "set_path", lab=lab, path=path, plan=plan if master else None)
            if record:
                fields = ("name", "remark", "scheme", "address", "port", "enable", "allowPrivateAddress",
                          "tlsVerifyMode", "pinnedCertSha256", "inboundSyncMode", "inboundTags", "outboundTag")
                payload = {k: record[k] for k in fields if k in record}
                guest.api(f"nodes/update/{record['id']}", {**payload, "basePath": path})
                probe_node(record["id"])
            if bot:
                url = model.public_url(host["domain"], host["ports"]["panel"], path)
                call(bot, "bot_url", url=url, lab=lab)

        try:
            apply(new)
        except Exception as exc:
            try:
                apply(old)
            except Exception as rollback:  # noqa: BLE001 - preserve both failures
                raise RuntimeError(f"Проверьте путь панели и связи после ошибки отката: {rollback}") from exc
            raise


def probe_node(db_id):
    result = guest.api(f"nodes/probe/{db_id}", {})
    if result.get("status") != "online" or result.get("xrayState", "running") != "running":
        raise RuntimeError("Мастер не видит ноду")


def changed_transport(node, inbound, transport):
    if transport not in {"tcp", "xhttp"}:
        raise ValueError("Неизвестный транспорт")
    ib = copy.deepcopy(inbound)
    stream = ib["streamSettings"]
    rs = stream["realitySettings"]
    keys = {"private_key": rs["privateKey"], "public_key": rs["settings"]["publicKey"], "short_ids": rs["shortIds"]}
    if transport == "xhttp":
        base = templates.build_vless_xhttp_inbound(node, **keys, xhttp_path="/api/v2/" + secrets.token_hex(6))
    else:
        base = templates.build_vless_tcp_inbound(node, **keys)
    stream.pop("tcpSettings", None)
    stream.pop("xhttpSettings", None)
    stream["network"] = transport
    field = transport + "Settings"
    stream[field] = base["streamSettings"][field]
    ib["disableFlow"] = transport == "xhttp"
    for client in ib["settings"]["clients"]:
        client["flow"] = "" if ib["disableFlow"] else "xtls-rprx-vision"
    return ib


def _cascade_user(outbound):
    """Validate both flat and legacy single-user VLESS outbounds."""
    try:
        if outbound["protocol"] != "vless":
            raise ValueError
        stream = outbound["streamSettings"]
        if stream["network"] not in ("tcp", "xhttp") or stream["security"] != "reality":
            raise ValueError
        if not isinstance(stream["realitySettings"], dict):
            raise TypeError
        settings = outbound["settings"]
        if "vnext" in settings:
            (server,) = settings["vnext"]
            (user,) = server["users"]
        else:
            server = user = settings
        if not isinstance(server["address"], str) or not server["address"].strip():
            raise ValueError
        if type(server["port"]) is not int or not 1 <= server["port"] <= 65535:
            raise ValueError
        if not isinstance(user["id"], str) or not user["id"].strip():
            raise ValueError
        return user
    except (KeyError, TypeError, ValueError) as exc:
        raise RuntimeError(f"Некорректный каскад {outbound['tag']}. Проверьте VLESS и REALITY.") from exc


def _cascade(tpl, node):
    tag = "cascade-" + node["id"]
    matches = [o for o in tpl.get("outbounds") or [] if isinstance(o, dict) and o.get("tag") == tag]
    if len(matches) != 1:
        raise RuntimeError(f"На мастере ожидался один {tag}, найдено {len(matches)}. Проверьте каскад.")
    return matches[0]


def sync_transport(db_id, ib) -> None:
    probe_node(db_id)
    stream = ib["streamSettings"]
    network = stream["network"]
    path = stream.get("xhttpSettings", {}).get("path", "")
    for _ in range(30):
        mirror = next((r for r in guest.api("inbounds/list") if r.get("nodeId") == db_id
                       and r["protocol"] == "vless" and r["port"] == ib["port"]), None)
        if mirror:
            remote = mirror["streamSettings"]
            if (remote["network"] == network
                    and remote.get("xhttpSettings", {}).get("path", "") == path
                    and {c["id"]: c.get("flow", "") for c in mirror["settings"]["clients"]}
                    == {c["id"]: c.get("flow", "") for c in ib["settings"]["clients"]}):
                break
        time.sleep(1)
    else:
        raise RuntimeError("На мастере не обновился транспорт")


def _snapshot_cascade_outbound(node):
    if not node.get("cascade_domain"):
        return None
    tpl, _ = guest.read_xray()
    outbound = _cascade(tpl, node)
    _cascade_user(outbound)
    if outbound["streamSettings"]["network"] != node["transport"]:
        raise RuntimeError(f"Транспорт {outbound['tag']} отличается от плана")
    return copy.deepcopy(outbound)


def _set_cascade_transport(node, outbound, ib):
    user = _cascade_user(outbound)
    stream = ib["streamSettings"]
    rs = stream["realitySettings"]
    updated = templates.build_cascade_outbound(
        {**node, "transport": stream["network"]}, client_uuid=user["id"],
        public_key=rs["settings"]["publicKey"], short_id=rs["shortIds"][0],
        xhttp_path=stream.get("xhttpSettings", {}).get("path", ""),
    )
    out_stream = outbound["streamSettings"]
    out_stream["network"] = stream["network"]
    out_stream.pop("tcpSettings", None)
    out_stream.pop("xhttpSettings", None)
    if "xhttpSettings" in updated["streamSettings"]:
        out_stream["xhttpSettings"] = updated["streamSettings"]["xhttpSettings"]
    user["flow"] = updated["settings"]["flow"]


def _restore_cascade(node, saved, attempted):
    # A timeout may happen before or after 3x-ui commits. Undo only our fields.
    tpl, url = guest.read_xray()
    live = _cascade(tpl, node)
    user = _cascade_user(live)
    old_user = _cascade_user(saved)
    if user["id"] != old_user["id"]:
        raise RuntimeError(f"Сменился клиент {live['tag']}. Проверьте каскад вручную.")
    fields = (
        (live["streamSettings"], saved["streamSettings"], attempted["streamSettings"],
         ("network", "tcpSettings", "xhttpSettings")),
        (user, old_user, _cascade_user(attempted), ("flow",)),
    )
    missing = object()
    changed = False
    for current, old, new, keys in fields:
        for key in keys:
            before, after = old.get(key, missing), new.get(key, missing)
            if before == after or current.get(key, missing) == before:
                continue
            if current.get(key, missing) != after:
                raise RuntimeError(f"Конфликт в {live['tag']} ({key}). Проверьте каскад вручную.")
            if before is missing:
                current.pop(key)
            else:
                current[key] = before
            changed = True
    if changed:
        guest.write_xray(tpl, url)


def switch_node_transport(plan, node, transport):
    db_id = node_record(node)["id"]
    lab = plan["lab"]
    with connections([node], lab=lab):
        old = call(node, "vless", lab=lab)
        if old["streamSettings"]["network"] != node["transport"]:
            raise RuntimeError("Транспорт на ноде отличается от плана")
        if node["transport"] == transport:
            return
        new = changed_transport(node, old, transport)
        saved_outbound = _snapshot_cascade_outbound(node)
        attempted = None
        try:
            result = call(node, "update_vless", lab=lab, inbound=new)
            if (result["streamSettings"]["network"] != transport
                    or result["streamSettings"]["realitySettings"] != old["streamSettings"]["realitySettings"]):
                raise RuntimeError("Нода не приняла новый транспорт")
            sync_transport(db_id, result)
            if saved_outbound is not None:
                tpl, url = guest.read_xray()
                outbound = _cascade(tpl, node)
                if outbound != saved_outbound:
                    raise RuntimeError(f"Каскад {outbound['tag']} изменён параллельно. Повторите операцию.")
                _set_cascade_transport(node, outbound, result)
                attempted = outbound
                guest.write_xray(tpl, url)
            changed = copy.deepcopy(plan)
            next(n for n in changed["nodes"] if n["id"] == node["id"])["transport"] = transport
            STATE_DB.save_plan(changed)
        except Exception as exc:
            try:
                call(node, "update_vless", lab=lab, inbound=old)
                sync_transport(db_id, old)
                if attempted is not None:
                    _restore_cascade(node, saved_outbound, attempted)
            except Exception as rollback:  # noqa: BLE001 - preserve both failures
                raise RuntimeError(f"Не удалось подтвердить откат транспорта: {rollback}") from exc
            raise
        node["transport"] = transport
