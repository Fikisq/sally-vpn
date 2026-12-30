"""Unit tests for single-host guest operations (UFW safety, panel overlay, Xray DNS, bot, teardown)."""

import base64
import hashlib
import io
import json
import sys
import tarfile
from pathlib import Path
from unittest.mock import Mock

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import guest
import model


@pytest.mark.parametrize("status", [403, 404, 200])
def test_reject_error_and_decoy_pages(status):
    response = Mock(status=status)
    response.headers.get_content_type.return_value = "text/html"
    response.read.return_value = b"<html>Welcome</html>"
    with pytest.raises(RuntimeError):
        guest._check_panel_page(response)


def _node(ssh_port=2222, transport="tcp", hy2=True):
    return model.make_node(
        node_id="de",
        ip="198.51.100.11",
        domain="de.example.com",
        name="🇩🇪 Германия",
        login="admin",
        ssh_port=ssh_port,
        transport=transport,
        hy2=hy2,
    )


def _master():
    return model.make_master(
        ip="203.0.113.10",
        domain="master.example.com",
        name="🇷🇺 Master",
        login="admin",
        subscriptions=True,
    )


def test_ufw_allows_custom_ssh_before_enable_and_restricts_panel(tmp_path, monkeypatch):
    calls = []

    def fake_run(*args, check=True, timeout=90, cwd=None):
        calls.append(args)
        if args[:2] == ("ufw", "status"):
            return "Status: inactive"
        return ""

    monkeypatch.setattr(guest, "STATE", tmp_path / "state")
    monkeypatch.setattr(guest, "run", fake_run)
    monkeypatch.setattr(guest, "check_host", lambda h, lab=False: "12")
    monkeypatch.setattr(guest, "save", lambda p, text, mode=0o600: False)
    (tmp_path / "state").mkdir(parents=True)
    (tmp_path / "state" / "owner").write_text("de")

    node = _node(ssh_port=2222, hy2=True)
    guest.system(node, trusted=["203.0.113.10", "198.51.100.11"], lab=False)

    ssh_idx = next(
        i for i, c in enumerate(calls) if c[:2] == ("ufw", "allow") and "2222/tcp" in c
    )
    enable_idx = next(i for i, c in enumerate(calls) if c == ("ufw", "--force", "enable"))
    assert ssh_idx < enable_idx

    panel_rules = [c for c in calls if c[:2] == ("ufw", "allow") and "2053" in c]
    assert len(panel_rules) == 2
    assert all("from" in c for c in panel_rules)
    assert any(c == ("ufw", "allow", "443/udp") for c in calls)


def test_teardown_never_deletes_ssh_rule(tmp_path, monkeypatch):
    calls = []
    removed_paths = []

    def fake_run(*args, check=True, timeout=90, cwd=None):
        calls.append(args)
        return ""

    state_dir = tmp_path / "state"
    state_dir.mkdir(parents=True)
    (state_dir / "trusted.json").write_text(json.dumps(["203.0.113.10", "198.51.100.11"]))
    monkeypatch.setattr(guest, "STATE", state_dir)
    monkeypatch.setattr(guest, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(guest, "run", fake_run)
    monkeypatch.setattr(guest, "_rm_tree", lambda p: removed_paths.append(str(p)))

    node = _node(ssh_port=2222, hy2=True)
    guest.teardown(node)

    delete_calls = [c for c in calls if c[:3] == ("ufw", "--force", "delete")]
    assert delete_calls
    assert not any("2222" in " ".join(c) for c in delete_calls)
    assert any("2053" in " ".join(c) for c in delete_calls)
    assert any("443/tcp" in " ".join(c) for c in delete_calls)
    assert any("443/udp" in " ".join(c) for c in delete_calls)


def test_master_panel_overlays_patched_binary(tmp_path, monkeypatch):
    state_dir = tmp_path / "state"
    cache_dir = tmp_path / "cache"
    panel_dir = tmp_path / "x-ui"
    state_dir.mkdir(parents=True)
    cache_dir.mkdir(parents=True)
    (state_dir / "owner").write_text("master")
    (state_dir / "configured").write_text("admin")

    stock_tgz = cache_dir / "panel.tgz"
    stock_tgz.write_bytes(b"stock-archive")
    stock_sha = hashlib.sha256(b"stock-archive").hexdigest()

    patched_bin = cache_dir / "x-ui-sally"
    patched_bytes = b"\x7fELF-sally-patched"
    patched_bin.write_bytes(patched_bytes)
    patched_sha = hashlib.sha256(patched_bytes).hexdigest()

    def fake_run(*args, check=True, timeout=90, cwd=None):
        if args[0] == "tar":
            (panel_dir / "bin").mkdir(parents=True, exist_ok=True)
            (panel_dir / "x-ui").write_bytes(b"stock-bin")
            (panel_dir / "bin" / "xray-linux-amd64").write_bytes(b"xray")
            (panel_dir / "bin" / "mtg-linux-amd64").write_bytes(b"mtg")
            (panel_dir / "x-ui.service.debian").write_bytes(b"[Unit]\n")
        return ""

    monkeypatch.setattr(guest, "STATE", state_dir)
    monkeypatch.setattr(guest, "CACHE", cache_dir)
    monkeypatch.setattr(guest, "PANEL", panel_dir)
    monkeypatch.setattr(guest, "ARCHIVE_SHA", stock_sha)
    monkeypatch.setattr(guest, "SYSTEMD_DIR", tmp_path / "systemd")
    monkeypatch.setattr(guest, "ETC_XUI", tmp_path / "etc-x-ui")
    monkeypatch.setattr(guest, "run", fake_run)
    monkeypatch.setattr(guest, "check_host", lambda h, lab=False: "12")
    monkeypatch.setattr(guest, "wait_panel", list)

    master = _master()
    guest.panel(master, password=None, master_binary_sha256=patched_sha, lab=False)
    assert (panel_dir / "x-ui").read_bytes() == patched_bytes


def test_configure_node_xray_creates_local_inbound_and_dns_out(tmp_path, monkeypatch):
    api_calls = []

    def fake_api(endpoint, data=None):
        api_calls.append((endpoint, data))
        if endpoint == "server/status":
            return {"xray": {"state": "running"}}
        if endpoint == "xray/":
            assert data == {}
            return {
                "xraySetting": json.dumps(
                    {
                        "routing": {"domainStrategy": "AsIs", "rules": []},
                        "outbounds": [{"tag": "direct", "protocol": "freedom"}],
                    }
                )
            }
        if endpoint == "inbounds/list":
            return []
        if endpoint == "inbounds/add":
            return {"id": 10 + len(api_calls), "remark": data["remark"], "port": data["port"]}
        return {}

    def fake_run(*args, check=True, timeout=90, cwd=None):
        if "x25519" in args:
            return "PrivateKey: priv-test-key\nPassword (PublicKey): pub-test-key\nHash32: h"
        return ""

    monkeypatch.setattr(guest, "api", fake_api)
    monkeypatch.setattr(guest, "run", fake_run)
    monkeypatch.setattr(guest, "check_host", lambda h, lab=False: "12")

    node = _node(transport="xhttp", hy2=True)
    result = guest.configure_node_xray(node, lab=False)

    setting_updates = [d for ep, d in api_calls if ep == "xray/update"]
    assert len(setting_updates) == 1
    tpl = json.loads(setting_updates[0]["xraySetting"])
    assert any(r.get("outboundTag") == "dns_out" and r.get("port") == "53" for r in tpl["routing"]["rules"])

    added = [d for ep, d in api_calls if ep == "inbounds/add"]
    assert len(added) == 2
    vless_add = next(d for d in added if d["protocol"] == "vless")
    assert vless_add["streamSettings"]["network"] == "xhttp"
    assert vless_add["streamSettings"]["realitySettings"]["target"] == "127.0.0.1:8443"
    assert result["public_key"] == "pub-test-key"
    assert result["xhttp_path"].startswith("/api/v2/")


def test_deploy_bot_prod_writes_env_with_subscription_base_and_lab_stages(tmp_path, monkeypatch):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, body in (
            ("compose.yaml", b"services:\n  bot:\n    env_file: .env\n"),
            ("src/vps_bot/__init__.py", b""),
        ):
            info = tarfile.TarInfo(name)
            info.size = len(body)
            tf.addfile(info, io.BytesIO(body))
    encoded = base64.b64encode(buf.getvalue()).decode("ascii")

    calls = []

    def fake_run(*args, check=True, timeout=90, cwd=None):
        calls.append((args, cwd))
        return "docker compose version" if args[:2] == ("docker", "compose") and "version" in args else ""

    monkeypatch.setattr(guest, "BOT_DIR", tmp_path / "sally-vpn")
    monkeypatch.setattr(guest, "run", fake_run)
    chowns = []
    monkeypatch.setattr(guest, "_chown_bot_dir", lambda p, mode: chowns.append((Path(p).name, mode)))
    ready_cmds = []
    monkeypatch.setattr(guest, "_wait_bot_ready", lambda compose_cmd: ready_cmds.append(compose_cmd) or True)

    # Lab mode: only compose config -q, no live .env secrets
    guest.deploy_bot(
        bundle_b64=encoded,
        lab=True,
        panel_url="https://master.sally.test:2053/",
        subscription_base="https://master.sally.test/sub/",
    )
    assert any("config" in c[0] for c in calls)
    assert not (tmp_path / "sally-vpn" / ".env").exists()

    # Prod mode: writes .env with SUBSCRIPTION_BASE, sets UID 10001 ownership, runs up -d --build
    calls.clear()
    guest.deploy_bot(
        bundle_b64=encoded,
        lab=False,
        panel_url="https://master.example.com:2053/main/",
        panel_token="tok-123",
        bot_token="999:tg-token",
        owner_id=123456,
        subscription_base="https://master.example.com/sub/",
    )
    env_text = (tmp_path / "sally-vpn" / ".env").read_text(encoding="utf-8")
    assert "BOT_TOKEN=999:tg-token" in env_text
    assert "OWNER_ID=123456" in env_text
    assert "PANEL_TOKEN=tok-123" in env_text
    assert "SUBSCRIPTION_BASE=https://master.example.com/sub/" in env_text
    assert any("up" in c[0] and "--build" in c[0] for c in calls)
    assert ("data", 0o700) in chowns
    assert ("diag-runtime", 0o750) in chowns
    assert ready_cmds == [["docker", "compose"]]


def test_configure_master_subscriptions_restarts_panel(monkeypatch):
    calls = []
    runs = []
    monkeypatch.setattr(guest, "api", lambda ep, data=None, method=None: calls.append(ep) or {})
    monkeypatch.setattr(guest, "run", lambda *a, **k: runs.append(a) or "")
    monkeypatch.setattr(guest, "wait_panel", list)
    plan = {"master": _master()}
    guest.configure_master_subscriptions(plan, profile={"Name": "Test", "ProxySites": []})
    assert "setting/update" in calls
    assert ("systemctl", "restart", "x-ui") in runs


def test_configure_node_xray_restarts_xray_service(monkeypatch):
    api_calls = []

    def fake_api(endpoint, data=None, method=None):
        api_calls.append(endpoint)
        if endpoint == "server/status":
            return {"xray": {"state": "running"}}
        if endpoint == "xray/":
            return {"xraySetting": "{}", "xray": {"state": "running"}}
        if endpoint == "inbounds/list":
            return [{"id": 1, "protocol": "vless", "port": 443, "streamSettings": {"realitySettings": {"shortIds": ["aa"], "settings": {"publicKey": "pk"}}}}]
        return {}

    monkeypatch.setattr(guest, "api", fake_api)
    monkeypatch.setattr(guest, "check_host", lambda h, lab=False: "12")
    guest.configure_node_xray(_node(hy2=False), lab=False)
    assert "server/restartXrayService" in api_calls


def test_master_panel_uses_random_web_base_path_on_fresh_install(tmp_path, monkeypatch):
    state_dir = tmp_path / "state"
    cache_dir = tmp_path / "cache"
    panel_dir = tmp_path / "x-ui"
    state_dir.mkdir()
    cache_dir.mkdir()
    (state_dir / "owner").write_text("master")
    (state_dir / "panel-installed").write_text("ok")
    run_calls = []

    def fake_run(*args, check=True, timeout=90, cwd=None):
        run_calls.append(args)
        if "-listenIP" in args:
            return "updated successfully"
        if "-getApiToken" in args:
            return "apiToken: tok123"
        return ""

    monkeypatch.setattr(guest, "STATE", state_dir)
    monkeypatch.setattr(guest, "CACHE", cache_dir)
    monkeypatch.setattr(guest, "PANEL", panel_dir)
    monkeypatch.setattr(guest, "SYSTEMD_DIR", tmp_path / "systemd")
    monkeypatch.setattr(guest, "run", fake_run)
    monkeypatch.setattr(guest, "check_host", lambda h, lab=False: "12")
    monkeypatch.setattr(guest, "wait_panel", list)
    monkeypatch.setattr(guest, "api", lambda ep, data=None, method=None: {})

    res = guest.panel(_master(), password="pw", lab=False)
    assert res["web_base_path"] != "/main/"
    assert res["web_base_path"].startswith("/") and res["web_base_path"].endswith("/")
    assert len(res["web_base_path"]) > 8
