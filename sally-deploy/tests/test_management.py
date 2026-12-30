import copy
import json
import sqlite3
import ssl
import sys
import threading
from contextlib import closing
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import guest
import model
import sally
import templates

import deploy


@pytest.fixture
def plan(tmp_path, monkeypatch):
    monkeypatch.setattr(deploy, "STATE_DB", model.StateDB(tmp_path / "deploy.sqlite"))
    return model.normalize_plan(
        json.loads((deploy.HERE / "lab/plan.json").read_text(encoding="utf8"))
    )


def test_switch_preserves_identity(plan):
    n = plan["nodes"][0]
    ib = templates.build_vless_tcp_inbound(n, private_key="key", public_key="pub", short_ids=["aa"])
    ib["id"] = 12
    ib["settings"]["clients"] = [{"id": "abc", "email": "one", "flow": "xtls-rprx-vision"}]
    new = deploy.changed_transport(n, ib, "xhttp")
    assert new["streamSettings"]["realitySettings"] == ib["streamSettings"]["realitySettings"]
    assert new["streamSettings"]["xhttpSettings"]["mode"] == "stream-up"
    assert new["settings"]["clients"][0]["flow"] == ""
    assert "tcpSettings" not in new["streamSettings"]
    back = deploy.changed_transport(n, new, "tcp")
    assert back["settings"] == ib["settings"]
    assert back["id"] == 12
    assert "xhttpSettings" not in back["streamSettings"]


def test_update_bot_panel_url_delegates_rollback_to_caller(tmp_path, monkeypatch):
    monkeypatch.setattr(guest, "BOT_DIR", tmp_path)
    env = tmp_path / ".env"
    old = "PANEL_URL=https://test/old/\nPANEL_TOKEN=keep\n"
    env.write_text(old)
    calls = []
    monkeypatch.setattr(guest, "run", lambda *a, **k: calls.append(a) or "ok")

    def ready(cmd):
        if "/new/" in env.read_text():
            raise RuntimeError("unready")

    monkeypatch.setattr(guest, "_wait_bot_ready", ready)
    checked = []
    monkeypatch.setattr(guest, "_check_bot_panel_access", lambda cmd: checked.append(cmd))
    with pytest.raises(RuntimeError, match="unready"):
        guest.update_bot_panel_url("https://test/new/", lab=False)
    # Single restart attempt; caller (reset_path) owns rolling back master + bot in order
    assert len([a for a in calls if "--no-deps" in a and a[-1] == "bot"]) == 1
    assert checked == []
    guest.update_bot_panel_url("https://test/old/", lab=False)
    assert env.read_text() == old
    assert len([a for a in calls if "--no-deps" in a and a[-1] == "bot"]) == 2
    assert len(checked) == 1


def test_update_panel_credentials_partial(plan, monkeypatch):
    def call(host, op, **args):
        if host["id"] != "master":
            raise RuntimeError("denied")

    monkeypatch.setattr(deploy, "call", call)
    with pytest.raises(RuntimeError):
        deploy.update_panel_credentials(
            plan, [plan["master"], plan["nodes"][0]], "newlogin", "secret123", lambda h: (h["login"], "old", "")
        )
    saved = deploy.STATE_DB.load_plan()
    assert saved["master"]["login"] == "newlogin"
    assert saved["nodes"][0]["login"] == "admin"
    assert "secret123" not in json.dumps(saved)


def test_reset_path_rollback_on_bot_error(plan, monkeypatch):
    calls = []

    def call(host, op, **args):
        calls.append((host["id"], op, args.get("path")))
        if op == "base_path":
            return "/old/"
        if op == "bot_url" and not args["url"].endswith("/old/"):
            raise RuntimeError("bot unavailable")

    monkeypatch.setattr(deploy, "call", call)
    with pytest.raises(RuntimeError, match="bot unavailable"):
        deploy.reset_path(plan, plan["master"])
    assert ("master", "set_path", "/old/") in calls


def test_management_loop(plan, monkeypatch, capsys):
    answers = iter(["1", "0"])
    monkeypatch.setattr("builtins.input", lambda label: next(answers))
    monkeypatch.setattr(
        deploy,
        "call",
        lambda *a, **k: {"path": "/base/", "services": {"x-ui": "active"}, "password": "forbidden"},
    )
    sally.run_manage_menu(copy.deepcopy(plan))
    out = capsys.readouterr().out
    assert out.count("8.") >= 2 and "forbidden" not in out
    assert ":2053/base/" in out and "x-ui" in out


def test_caddy_only_once_after_tls_delay(monkeypatch, tmp_path):
    monkeypatch.setattr(guest, "STATE", tmp_path)
    monkeypatch.setattr(guest.time, "sleep", lambda _: None)
    ticks = iter(range(0, 1000, 5))
    monkeypatch.setattr(guest.time, "monotonic", lambda: next(ticks))
    calls = []
    monkeypatch.setattr(guest, "run", lambda *a, **k: calls.append(a))

    def fail(*a, **k):
        raise ssl.SSLError("handshake")

    monkeypatch.setattr(guest.urllib.request, "urlopen", fail)
    with pytest.raises(RuntimeError):
        guest.wait_https("https://test/", lab=False)
    assert calls == [("systemctl", "restart", "caddy")]


def test_switch_node_transport_rolls_back(plan, monkeypatch):
    node = plan["nodes"][0]
    ib = templates.build_vless_tcp_inbound(
        node, private_key="key", public_key="pub", short_ids=["aa"]
    )
    ib["id"] = 10
    applied = []

    def call(host, op, **args):
        if op == "vless":
            return ib
        applied.append(args["inbound"])
        return applied[-1]

    monkeypatch.setattr(deploy, "call", call)
    monkeypatch.setattr(deploy, "node_record", lambda n: {"id": 11})
    monkeypatch.setattr(deploy, "_snapshot_cascade_outbound", lambda n: None)

    def sync(*args, **kwargs):
        if len(applied) == 1:
            raise RuntimeError("sync")

    monkeypatch.setattr(deploy, "sync_transport", sync)
    with pytest.raises(RuntimeError, match="sync"):
        deploy.switch_node_transport(plan, node, "xhttp")
    assert applied[-1] == ib
    assert deploy.STATE_DB.load_plan() is None
    assert node["transport"] == "tcp"


def test_xray_form_wire_format(tmp_path, monkeypatch):
    import io
    import urllib.parse

    monkeypatch.setattr(guest, "STATE", tmp_path)
    (tmp_path / "admin.token").write_text("test")

    def urlopen(req, timeout):
        if req.full_url.endswith("/xray/"):
            data = json.dumps(
                {"xraySetting": {"dns": {}}, "outboundTestUrl": "https://example.org/"}
            )
            return io.BytesIO(json.dumps({"success": True, "obj": data}).encode())
        if req.full_url.endswith("/server/status"):
            return io.BytesIO(b'{"success":true,"obj":{"xray":{"state":"running"}}}')
        if req.full_url.endswith("/restartXrayService"):
            return io.BytesIO(b'{"success":true}')
        assert req.full_url.endswith("/xray/update")
        assert req.get_header("Content-type") == "application/x-www-form-urlencoded"
        fields = urllib.parse.parse_qs(req.data.decode())
        assert fields["outboundTestUrl"] == ["https://example.org/"]
        assert json.loads(fields["xraySetting"][0]) == {"dns": {}}
        return io.BytesIO(b'{"success":true}')

    monkeypatch.setattr(guest.urllib.request, "urlopen", urlopen)
    tpl, url = guest.read_xray()
    guest.write_xray(tpl, url)


def test_shortcut_preserves_unmanaged_file(tmp_path, monkeypatch):
    shortcut = tmp_path / "sally"
    monkeypatch.setattr(sally, "SHORTCUT", shortcut)
    sally.shortcut(True)
    assert "--lab" in shortcut.read_text()
    # Managed shortcut updates cleanly when mode/path changes
    sally.shortcut(False)
    assert "--lab" not in shortcut.read_text()
    sally.shortcut(False, remove=True)
    assert not shortcut.exists()
    shortcut.write_text("custom")
    sally.shortcut(False)
    assert shortcut.read_text() == "custom"


@pytest.mark.parametrize("flat", [True, False])
def test_sync_normalized_cascade(flat, plan, monkeypatch):
    node = plan["nodes"][0]
    ib = templates.build_vless_xhttp_inbound(
        node, private_key="key", public_key="pub", short_ids=["aa"], xhttp_path="/path"
    )
    ib["nodeId"] = 1
    outbound = templates.build_cascade_outbound(node, client_uuid="keep", public_key="pub", short_id="aa")
    user = outbound["settings"]
    if not flat:
        server = {"address": user.pop("address"), "port": user.pop("port"), "users": [user]}
        outbound["settings"] = {"vnext": [server]}
    monkeypatch.setattr(
        guest, "api", lambda ep, *a: [ib] if ep == "inbounds/list" else {"status": "online"}
    )
    assert deploy.sync_transport(1, ib) is None
    deploy._set_cascade_transport(node, outbound, ib)
    assert user["id"] == "keep" and user["flow"] == ""
    assert outbound["streamSettings"]["xhttpSettings"]["path"] == "/path"


def test_flow_repair_only_for_selected_inbound(monkeypatch):
    before = {"id": 42, "settings": {"clients": [{"email": "a+b", "id": "keep"}]}}
    wanted = copy.deepcopy(before)
    wanted["settings"]["clients"][0]["flow"] = "xtls-rprx-vision"
    calls = []
    monkeypatch.setattr(guest, "api", lambda endpoint, data: calls.append((endpoint, data)))
    monkeypatch.setattr(guest, "node_vless", lambda h: wanted)
    guest.sync_flows({}, before, wanted)
    assert calls == [("clients/update?email=a%2Bb&inboundIds=42", {"flow": "xtls-rprx-vision"})]


def test_flat_cascade_for_current_xray(plan):
    n = plan["nodes"][0]
    ob = templates.build_cascade_outbound(n, client_uuid="keep", public_key="pub", short_id="aa")
    assert ob["settings"]["id"] == "keep"
    assert ob["settings"]["flow"] == "xtls-rprx-vision"


@pytest.mark.parametrize("error", [ssl.SSLCertVerificationError(), TimeoutError()])
def test_no_restart_for_other_failures(error, monkeypatch, tmp_path):
    monkeypatch.setattr(guest, "STATE", tmp_path)
    monkeypatch.setattr(guest.time, "sleep", lambda _: None)
    monkeypatch.setattr(guest, "run", lambda *a: pytest.fail("unexpected restart"))

    def fail(*a, **k):
        raise error

    monkeypatch.setattr(guest.urllib.request, "urlopen", fail)
    with pytest.raises(RuntimeError):
        guest.wait_https("https://test/", lab=False)


def test_attach_existing_node_validates_version_db_ufw_and_token(tmp_path, monkeypatch):
    panel_dir = tmp_path / "x-ui"
    etc_dir = tmp_path / "etc-x-ui"
    panel_dir.mkdir()
    etc_dir.mkdir()
    (panel_dir / "x-ui").write_text("elf")
    db = etc_dir / "x-ui.db"
    conn = sqlite3.connect(db)
    conn.execute("CREATE TABLE api_tokens (name TEXT PRIMARY KEY, scope TEXT)")
    conn.commit()
    conn.close()

    monkeypatch.setattr(guest, "PANEL", panel_dir)
    monkeypatch.setattr(guest, "ETC_XUI", etc_dir)
    node = model.make_node(
        node_id="fi",
        ip="198.51.100.20",
        domain="fi.example.com",
        name="FI",
        ports={"panel": 60256},
        mode="existing",
    )

    # 1. Old version < 3.13 is rejected before touching UFW or tokens
    monkeypatch.setattr(
        guest,
        "run",
        lambda *a, **k: "active" if "is-active" in a else ("v3.12.9" if "-v" in a else ""),
    )
    with pytest.raises(RuntimeError, match="3.12.9"):
        guest.attach_existing_node(node, master_ip="203.0.113.10")

    # 2. Version 3.13.5 succeeds with warning, reads webBasePath, adds single UFW rule and returns node-sync token
    calls = []

    def fake_run(*a, **k):
        calls.append(a)
        if "is-active" in a:
            return "active"
        if "-v" in a:
            return "v3.13.5"
        if "-show" in a:
            return "port: 20530\nwebBasePath: /custom/\n"
        if a[:2] == ("ufw", "status"):
            return "Status: active\n"
        if "-getApiToken" in a:
            return "apiToken: sync-tok-999\n"
        return ""

    monkeypatch.setattr(guest, "run", fake_run)
    monkeypatch.setattr(guest.shutil, "which", lambda cmd: "/usr/sbin/ufw" if cmd == "ufw" else None)
    res = guest.attach_existing_node(node, master_ip="203.0.113.10")
    assert res["version"] == "3.13.5"
    assert "3.13.5" in res["warning"]
    assert res["web_base_path"] == "/custom/"
    assert res["node_sync_token"] == "sync-tok-999"
    assert any("comment" in c and "sally-node-sync" in c for c in calls)


@pytest.mark.parametrize("crash", ["registered", "unacknowledged", "revoking"])
def test_retry_and_cleanup_scoped_tokens(tmp_path, monkeypatch, crash):
    monkeypatch.setattr(guest, "ETC_XUI", tmp_path)
    monkeypatch.setattr(guest, "PANEL", tmp_path)
    monkeypatch.setattr(guest.shutil, "which", lambda cmd: None)
    (tmp_path / "x-ui").touch()
    db = tmp_path / "x-ui.db"
    with closing(sqlite3.connect(db)) as con, con:
        con.execute("CREATE TABLE api_tokens(name TEXT PRIMARY KEY, scope TEXT)")
        con.execute("INSERT INTO api_tokens VALUES('sally-node-sync-other', 'node-sync')")

    issued = []

    def cli(*a, **kwargs):
        if "-getApiToken" in a:
            issued.append(a[a.index("-tokenName") + 1])
            with closing(sqlite3.connect(db)) as con, con:
                con.execute("INSERT OR REPLACE INTO api_tokens VALUES(?, 'node-sync')", (a[a.index("-tokenName") + 1],))
            return "apiToken: test-only"
        return "active" if "is-active" in a else "v3.13.0"

    def names():
        with closing(sqlite3.connect(db)) as con, con:
            return {r[0] for r in con.execute("SELECT name FROM api_tokens")}

    monkeypatch.setattr(guest, "run", cli)
    node = {"id": "test", "panel_base_path": "/", "ports": {"panel": 2053}}
    args = {"master_ip": "192.0.2.1"}
    first = guest.handle("attach_existing_node", node, args)
    guest.handle("confirm_existing_node", node, {**args, "slot": first["slot"]})
    active = names()
    info = guest.handle("attach_existing_node", node, args)
    assert names() > active and len(names()) == 3
    registered = {**args, "slot": info["slot"], "db_id": 77}
    if crash != "unacknowledged":
        guest.handle("registered_existing_node", node, registered)
    if crash == "revoking":
        with monkeypatch.context() as mp:
            def crash_before_revoke(names):
                raise OSError("crash")

            mp.setattr(guest, "_revoke_slots", crash_before_revoke)
            with pytest.raises(OSError):
                guest.handle("confirm_existing_node", node, registered)
        assert guest._sync_slots(args["master_ip"])[1]["active"] == info["slot"]
    before = len(issued)
    retry = guest.handle("attach_existing_node", node, args)
    assert info["slot"] not in issued[before:]
    if crash in ("registered", "revoking"):
        assert retry["db_id"] == 77 and len(issued) == before
    if crash == "unacknowledged":
        for _ in range(2):
            assert info["slot"] in names()
            retry = guest.handle("attach_existing_node", node, args)
        assert len(set(issued)) == len(issued)
    info = retry
    guest.handle("confirm_existing_node", node, {**args, "slot": info["slot"]})
    assert names() == {"sally-node-sync-other", info["slot"]}
    guest.handle("attach_existing_node", node, args)
    for _ in range(2):
        guest.handle("detach_existing_node", node, args)
        assert names() == {"sally-node-sync-other"}


def test_attach_existing_node_nested_path_and_early_validation(tmp_path, monkeypatch):
    panel_dir = tmp_path / "x-ui"
    etc_dir = tmp_path / "etc-x-ui"
    panel_dir.mkdir()
    etc_dir.mkdir()
    (panel_dir / "x-ui").write_text("elf")
    conn = sqlite3.connect(etc_dir / "x-ui.db")
    conn.execute("CREATE TABLE api_tokens (name TEXT PRIMARY KEY, scope TEXT)")
    conn.commit()
    conn.close()

    monkeypatch.setattr(guest, "PANEL", panel_dir)
    monkeypatch.setattr(guest, "ETC_XUI", etc_dir)
    monkeypatch.setattr(guest.shutil, "which", lambda cmd: "/usr/sbin/ufw" if cmd == "ufw" else None)

    node = model.make_node(
        node_id="fi",
        ip="198.51.100.20",
        domain="fi.example.com",
        name="198.51.100.20",
        ports={"panel": 60256},
        mode="existing",
    )

    # Nested /admin/ui/ path works in both guest and model.normalize_plan
    def run_nested(*a, **k):
        if "is-active" in a:
            return "active"
        if "-v" in a:
            return "v3.13.0"
        if "-show" in a:
            return "webBasePath: /admin/ui/\n"
        if a[:2] == ("ufw", "status"):
            return "Status: inactive\n"
        if "-getApiToken" in a:
            return "apiToken: tok-nested\n"
        return ""

    monkeypatch.setattr(guest, "run", run_nested)
    res = guest.attach_existing_node(node, master_ip="203.0.113.10")
    assert res["web_base_path"] == "/admin/ui/"
    assert templates.normalize_web_base_path("/admin/ui/") == "/admin/ui/"

    # Invalid webBasePath fails BEFORE touching UFW or minting tokens
    mutated = []

    def run_bad_path(*a, **k):
        if a[0] == "ufw" or "-getApiToken" in a:
            mutated.append(a)
        if "is-active" in a:
            return "active"
        if "-v" in a:
            return "v3.13.0"
        if "-show" in a:
            return "webBasePath: /bad..path/\n"
        return ""

    monkeypatch.setattr(guest, "run", run_bad_path)
    with pytest.raises(RuntimeError, match="webBasePath"):
        guest.attach_existing_node(node, master_ip="203.0.113.10")
    assert mutated == []


def test_attach_and_detach_existing_node_ufw_missing_and_ownership(tmp_path, monkeypatch):
    panel_dir = tmp_path / "x-ui"
    etc_dir = tmp_path / "etc-x-ui"
    panel_dir.mkdir()
    etc_dir.mkdir()
    (panel_dir / "x-ui").write_text("elf")
    conn = sqlite3.connect(etc_dir / "x-ui.db")
    conn.execute("CREATE TABLE api_tokens (name TEXT PRIMARY KEY, scope TEXT)")
    conn.commit()
    conn.close()

    monkeypatch.setattr(guest, "PANEL", panel_dir)
    monkeypatch.setattr(guest, "ETC_XUI", etc_dir)
    node = model.make_node(
        node_id="fi",
        ip="198.51.100.20",
        domain="fi.example.com",
        name="198.51.100.20",
        ports={"panel": 60256},
        mode="existing",
    )

    # 1. Missing ufw binary never raises FileNotFoundError
    monkeypatch.setattr(guest.shutil, "which", lambda cmd: None)
    monkeypatch.setattr(
        guest,
        "run",
        lambda *a, **k: (
            "active" if "is-active" in a else
            "v3.13.0" if "-v" in a else
            "webBasePath: /\n" if "-show" in a else
            "apiToken: tok1\n" if "-getApiToken" in a else
            (_ for _ in ()).throw(FileNotFoundError("ufw"))
        ),
    )
    guest.attach_existing_node(node, master_ip="203.0.113.10")
    guest.detach_existing_node(node, master_ip="203.0.113.10")

    # 2. Pre-existing user UFW rule is NOT marked as added and NOT deleted on detach
    ufw_cmds = []
    monkeypatch.setattr(guest.shutil, "which", lambda cmd: "/usr/sbin/ufw" if cmd == "ufw" else None)

    def run_preexisting(*a, **k):
        if a[0] == "ufw":
            ufw_cmds.append(a)
        if "is-active" in a:
            return "active"
        if "-v" in a:
            return "v3.13.0"
        if "-show" in a:
            return "webBasePath: /\n"
        if a[:2] == ("ufw", "status"):
            return "Status: active\n\nTo Action From\n-- ------ ----\n60256/tcp ALLOW 203.0.113.10\n"
        if "-getApiToken" in a:
            return "apiToken: tok2\n"
        return ""

    monkeypatch.setattr(guest, "run", run_preexisting)
    guest.attach_existing_node(node, master_ip="203.0.113.10")
    assert not any(c[:2] == ("ufw", "allow") for c in ufw_cmds)
    guest.detach_existing_node(node, master_ip="203.0.113.10")
    assert not any("--force" in c for c in ufw_cmds)

    # A previous attempt created the rule, then timed out before the plan was saved.
    status = "Status: active\n60256/tcp ALLOW 203.0.113.10 # sally-node-sync"
    def retry(*a, **kwargs):
        if a[:2] == ("ufw", "status"):
            return status
        return run_preexisting(*a, **kwargs)

    monkeypatch.setattr(guest, "run", retry)
    guest.attach_existing_node(node, master_ip="203.0.113.10")
    with pytest.raises(RuntimeError, match="UFW"):
        guest.detach_existing_node(node, master_ip="203.0.113.10")
    assert any("--force" in c for c in ufw_cmds)


@pytest.mark.parametrize("operation", ["remove", "register"])
def test_partial_node_match_has_no_side_effects(plan, monkeypatch, operation):
    node = plan["nodes"][0]
    node["cascade_domain"] = ""
    node["cascade_port"] = None
    calls = []

    def api(endpoint, *args):
        calls.append(endpoint)
        if endpoint == "nodes/list":
            return [{"id": 99, "address": node["domain"], "name": "unrelated"}]
        return []

    monkeypatch.setattr(guest, "api", api)
    monkeypatch.setattr(deploy, "sync_sally_failover_profile", lambda p: calls.append("sync"))
    monkeypatch.setattr(deploy, "call", lambda *a, **k: calls.append("call"))
    with pytest.raises(RuntimeError, match="Конфликт"):
        if operation == "register":
            deploy._register_node(node, "demo", lab=True)
        else:
            deploy.remove_node(plan, node["id"])
    assert calls == ["nodes/list"]


def test_remove_existing_node_disables_sync_before_deleting_master_inbounds(plan, monkeypatch):
    ext = model.make_node(
        node_id="ext1",
        ip="192.168.128.20",
        domain="ext1.sally.test",
        name="192.168.128.20",
        ssh_key="/root/.ssh/sally_lab",
        ports={"panel": 60256},
        mode="existing",
    )
    plan_with_ext = model.add_node_to_plan(plan, ext)
    api_calls = []

    def fake_api(ep, payload=None):
        api_calls.append((ep, payload))
        if ep == "nodes/list":
            return [{"id": 77, "name": "ext1", "address": "ext1.sally.test"}]
        if ep == "inbounds/list":
            return [{"id": 501, "nodeId": 77}, {"id": 502, "nodeId": 77}]
        if ep == "hosts/raw":
            return [{"id": 13, "address": "ext1.sally.test", "inboundId": 999}]
        return {}

    @deploy.contextlib.contextmanager
    def fake_conns(*a, **k):
        yield

    monkeypatch.setattr(deploy, "connections", fake_conns)
    monkeypatch.setattr(deploy, "call", lambda *a, **k: {})
    monkeypatch.setattr(deploy, "sync_sally_failover_profile", lambda p: None)
    monkeypatch.setattr(guest, "api", fake_api)

    deploy.remove_node(plan_with_ext, "ext1", wipe_host=False)
    endpoints = [ep for ep, _ in api_calls]
    assert ("nodes/setEnable/77", {"enable": False}) in api_calls
    assert "hosts/del/13" not in endpoints
    disable_idx = endpoints.index("nodes/setEnable/77")
    del_ib_idx = endpoints.index("inbounds/del/501")
    del_node_idx = endpoints.index("nodes/del/77")
    assert disable_idx < del_ib_idx < del_node_idx


def test_add_managed_node_does_not_open_ssh_to_existing_nodes(plan, monkeypatch):
    ext = model.make_node(
        node_id="ext1",
        ip="192.168.128.20",
        domain="ext1.sally.test",
        name="192.168.128.20",
        ssh_key="/root/.ssh/sally_lab",
        ports={"panel": 60256},
        mode="existing",
    )
    plan_with_ext = model.add_node_to_plan(plan, ext)
    new_managed = model.make_node(
        node_id="nl",
        ip="192.168.128.25",
        domain="nl.sally.test",
        name="192.168.128.25",
        ssh_key="/root/.ssh/sally_lab",
        mode="managed",
    )
    connected_ids = []

    @deploy.contextlib.contextmanager
    def fake_conns(nodes, **k):
        connected_ids.extend(n["id"] for n in nodes)
        yield

    monkeypatch.setattr(deploy, "connections", fake_conns)
    monkeypatch.setattr(deploy, "ensure_artifacts", lambda *a, **k: {})
    monkeypatch.setattr(deploy, "_push_stock_archive", lambda *a, **k: None)
    monkeypatch.setattr(deploy, "_install_lab_ca_bundle", lambda *a, **k: None)
    monkeypatch.setattr(deploy, "_register_node", lambda *a, **k: 88)
    monkeypatch.setattr(deploy, "_wait_nodes_online", lambda *a, **k: None)
    monkeypatch.setattr(deploy, "_ensure_node_inbounds_on_master", lambda *a, **k: None)
    monkeypatch.setattr(deploy, "sync_sally_failover_profile", lambda *a, **k: None)
    monkeypatch.setattr(
        deploy,
        "call",
        lambda h, op, **k: {"node_sync_token": "tok", "web_base_path": "/"} if op == "panel" else {},
    )

    deploy.add_node(plan_with_ext, new_managed, auto=True)
    assert "nl" in connected_ids
    assert "ext1" not in connected_ids


def test_add_and_remove_existing_node_never_runs_packages_or_teardown(plan, monkeypatch):
    ext = model.make_node(
        node_id="ext1",
        ip="192.168.128.20",
        domain="ext1.sally.test",
        name="External",
        ssh_key="/root/.ssh/sally_lab",
        ports={"panel": 60256},
        mode="existing",
    )
    ops = []

    def fake_call(host, op, **args):
        ops.append((host["id"], op))
        if op == "attach_existing_node":
            assert args.get("lab") is True
            return {"version": "3.13.0", "warning": "", "web_base_path": "/ext/", "node_sync_token": "tok", "slot": "test"}
        return {}

    @deploy.contextlib.contextmanager
    def fake_conns(*a, **k):
        yield

    monkeypatch.setattr(deploy, "connections", fake_conns)
    monkeypatch.setattr(deploy, "call", fake_call)
    monkeypatch.setattr(deploy, "_register_node", lambda n, tok, lab=False, path="/": 77)
    monkeypatch.setattr(deploy, "_wait_nodes_online", lambda ids: None)
    monkeypatch.setattr(deploy, "probe_node", lambda db_id: ops.append(("master", f"probe:{db_id}")))
    monkeypatch.setattr(deploy, "sync_sally_failover_profile", lambda p: None)
    monkeypatch.setattr(guest, "api", lambda ep, *a: [] if ep in ("inbounds/list", "hosts/raw", "nodes/list") else {})

    updated = deploy.add_node(plan, ext, auto=True)
    assert ("ext1", "attach_existing_node") in ops
    assert ops.index(("master", "probe:77")) < ops.index(("ext1", "confirm_existing_node"))
    assert not any(h == "ext1" and op in ("packages", "system", "panel", "web", "configure_node_xray") for h, op in ops)

    ops.clear()
    deploy.remove_node(updated, "ext1", wipe_host=True)
    assert ("ext1", "detach_existing_node") in ops
    assert not any(h == "ext1" and op == "teardown" for h, op in ops)


def test_existing_node_cannot_host_bot_and_is_excluded_from_managed_selection(plan):
    ext = model.make_node(
        node_id="ext1",
        ip="192.168.128.20",
        domain="ext1.sally.test",
        name="External",
        ssh_key="/root/.ssh/sally_lab",
        mode="existing",
    )
    bad = copy.deepcopy(plan)
    bad["nodes"].append(ext)
    bad["bot"]["host"] = "ext1"
    with pytest.raises(ValueError, match="внешней"):
        model.normalize_plan(bad)


def test_xray_waits_for_running(monkeypatch):
    states = iter(["stopped", "running"])
    monkeypatch.setattr(guest, "api", lambda ep: {"xray": {"state": next(states)}})
    monkeypatch.setattr(guest.time, "sleep", lambda s: None)
    guest.wait_xray()
    assert next(states, None) is None


def test_install_creates_bot_token_before_nodes_and_refreshes_master_outbounds(tmp_path, monkeypatch):
    monkeypatch.setattr(deploy, "STATE_DB", model.StateDB(tmp_path / "deploy.sqlite"))
    plan = model.normalize_plan(
        {
            "version": 2,
            "lab": False,
            "master": model.make_master(ip="203.0.113.10", domain="master.example.com"),
            "nodes": [
                model.make_node(
                    node_id="de",
                    ip="198.51.100.11",
                    domain="de.example.com",
                    name="DE",
                    ssh_key="/root/.ssh/id_ed25519",
                )
            ],
            "extra_ips": [],
            "bot": {"host": "master", "subscription_base": ""},
            "artifacts": {"master_binary_sha256": "a" * 64},
        },
        lab=False,
    )
    events = []
    monkeypatch.setattr(deploy, "ensure_artifacts", lambda p, include_master=True: {"master_binary_sha256": "a" * 64})
    monkeypatch.setattr(deploy, "_push_stock_archive", lambda n, lab=False: None)
    monkeypatch.setattr(deploy, "_register_node", lambda *a, **k: 1)
    monkeypatch.setattr(deploy, "_wait_nodes_online", lambda ids: None)
    monkeypatch.setattr(deploy, "_ensure_node_inbounds_on_master", lambda *a, **k: {"vless_id": 1})
    monkeypatch.setattr(deploy, "_sync_master_cascades", lambda *a, **k: events.append("cascades"))
    monkeypatch.setattr(deploy, "sync_sally_failover_profile", lambda p: None)
    monkeypatch.setattr(deploy, "package_bot_bundle", lambda root: b"tgz")
    monkeypatch.setattr(guest, "create_bot_api_token", lambda: events.append("bot_token") or "tok-1")
    monkeypatch.setattr(guest, "run", lambda *a, **k: events.append(("run", a)) or "")

    @deploy.contextlib.contextmanager
    def fake_conns(*a, **k):
        yield

    monkeypatch.setattr(deploy, "connections", fake_conns)

    def fake_call(host, op, **args):
        if op == "panel":
            return {"web_base_path": "/main/", "node_sync_token": "sync"}
        if op == "web":
            return {"ca": ""}
        if op == "configure_node_xray":
            events.append("node_xray")
            return {"public_key": "pub", "short_id": "aa", "xhttp_path": ""}
        if op == "deploy_bot":
            assert args["panel_token"] == "tok-1"
            assert args["start"] is False
            events.append("deploy_bot_build")
        if op == "start_bot":
            events.append("start_bot")
        return {}

    monkeypatch.setattr(deploy, "call", fake_call)
    deploy.install(
        plan,
        passwords={"master": "pw1", "de": "pw2"},
        bot_secrets={"bot_token": "1:tok", "owner_id": 42},
    )
    assert events.index("bot_token") < events.index("node_xray")
    assert events.index("cascades") < events.index("start_bot")


def test_set_panel_path_preserves_custom_sites_and_haproxy(plan, tmp_path, monkeypatch):
    monkeypatch.setattr(guest, "STATE", tmp_path)
    saved_paths = []
    replaced = []
    orig_save = guest.save

    def spy_save(path, content, mode=0o600):
        saved_paths.append(str(path))
        return orig_save(path, content, mode)

    monkeypatch.setattr(guest, "save", spy_save)
    monkeypatch.setattr(guest, "run", lambda *a, **k: "Base URI path set successfully")
    monkeypatch.setattr(guest, "wait_panel", lambda: None)
    monkeypatch.setattr(guest, "schedule_geo", lambda: None)
    monkeypatch.setattr(guest, "replace_config", lambda svc, *a, **k: replaced.append(svc))
    monkeypatch.setattr(guest, "wait_https", lambda url, lab=False: None)

    guest.set_panel_path(plan["master"], "/freshpath/", plan=plan, lab=True)
    assert replaced == ["caddy"]
    assert not any("index.html" in p for p in saved_paths)


def test_switch_node_transport_preserves_custom_sockopt_and_restores_exact_outbound(plan, monkeypatch):
    node = plan["nodes"][0]
    ib_old = templates.build_vless_tcp_inbound(node, private_key="key", public_key="pub", short_ids=["aa"])
    ib_old["id"] = 10
    ib_old["nodeId"] = 11
    current_ib = [copy.deepcopy(ib_old)]

    orig_outbound = templates.build_cascade_outbound(node, client_uuid="u1", public_key="pub", short_id="aa")
    orig_outbound["streamSettings"]["sockopt"] = {"mark": 255, "tcpFastOpen": True}
    orig_outbound["customMeta"] = "keep-me"
    tpl_state = {"outbounds": [copy.deepcopy(orig_outbound)]}

    def fake_call(host, op, **args):
        if op == "vless":
            return copy.deepcopy(current_ib[0])
        if op == "update_vless":
            updated = copy.deepcopy(args["inbound"])
            updated["nodeId"] = 11
            current_ib[0] = updated
            return copy.deepcopy(updated)
        return {}

    monkeypatch.setattr(deploy, "call", fake_call)
    monkeypatch.setattr(deploy, "node_record", lambda n: {"id": 11})
    monkeypatch.setattr(guest, "api", lambda ep, *a: [copy.deepcopy(current_ib[0])] if ep == "inbounds/list" else {"status": "online"})
    monkeypatch.setattr(guest, "read_xray", lambda: (copy.deepcopy(tpl_state), "test"))

    def fake_write(tpl, url):
        tpl_state["outbounds"] = copy.deepcopy(tpl["outbounds"])

    monkeypatch.setattr(guest, "write_xray", fake_write)
    monkeypatch.setattr(deploy.STATE_DB, "save_plan", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("sqlite fail")))

    with pytest.raises(RuntimeError, match="sqlite fail"):
        deploy.switch_node_transport(plan, node, "xhttp")
    assert tpl_state["outbounds"][0] == orig_outbound

    # Happy path preserves sockopt while switching to xhttp
    monkeypatch.setattr(deploy.STATE_DB, "save_plan", lambda *a, **k: None)
    deploy.switch_node_transport(plan, node, "xhttp")
    assert tpl_state["outbounds"][0]["streamSettings"]["network"] == "xhttp"
    assert tpl_state["outbounds"][0]["streamSettings"]["sockopt"] == {"mark": 255, "tcpFastOpen": True}
    assert tpl_state["outbounds"][0]["customMeta"] == "keep-me"


def test_check_bot_panel_access_probes_authenticated_api_from_container(monkeypatch, tmp_path):
    monkeypatch.setattr(guest, "BOT_DIR", tmp_path)
    calls = []
    monkeypatch.setattr(guest, "run", lambda *a, **k: calls.append((a, k)) or "")
    guest._check_bot_panel_access(["docker", "compose"])
    assert len(calls) == 1
    args, kwargs = calls[0]
    assert args[:6] == ("docker", "compose", "exec", "-T", "bot", "python")
    assert "PANEL_URL" in args[7] and "PANEL_TOKEN" in args[7] and "inbounds/list" in args[7]
    assert kwargs["cwd"] == tmp_path


def test_update_panel_credentials_accepts_actual_login_for_desync_recovery(plan, monkeypatch):
    seen = []

    def fake_call(host, op, **args):
        seen.append(args["form"])
        return True

    monkeypatch.setattr(deploy, "call", fake_call)
    deploy.update_panel_credentials(
        plan,
        [plan["master"]],
        "",
        "newpass",
        lambda h: ("actual_panel_login", "oldpass", "123456"),
    )
    assert seen == [
        {
            "oldUsername": "actual_panel_login",
            "oldPassword": "oldpass",
            "twoFactorCode": "123456",
            "newUsername": "actual_panel_login",
            "newPassword": "newpass",
        }
    ]
    assert deploy.STATE_DB.load_plan()["master"]["login"] == "actual_panel_login"


def test_menu_choice_2_strips_new_password(plan, monkeypatch):
    answers = iter(["2", "1", "", "0"])
    passwords = iter(["  secret123  ", "secret123"])
    monkeypatch.setattr("builtins.input", lambda label: next(answers))
    monkeypatch.setattr(sally.getpass, "getpass", lambda prompt="": next(passwords))
    called = []
    monkeypatch.setattr(
        deploy,
        "update_panel_credentials",
        lambda p, hosts, login, pw, cur: called.append((login, pw)),
    )
    sally.run_manage_menu(copy.deepcopy(plan))
    assert called == [("", "secret123")]


def test_public_url_includes_non_standard_entry_port(plan, monkeypatch, capsys):
    assert model.public_url("master.example.com", 443, "/sub/") == "https://master.example.com/sub/"
    assert model.public_url("master.example.com", 4443, "/sub/") == "https://master.example.com:4443/sub/"

    custom = copy.deepcopy(plan)
    custom["master"]["ports"]["entry"] = 4443
    monkeypatch.setattr(
        deploy,
        "call",
        lambda *a, **k: {"path": "/base/", "services": {"x-ui": "active"}},
    )
    sally.show_status(custom)
    out = capsys.readouterr().out
    assert "https://master.sally.test:4443/sub/" in out
    assert "https://master.sally.test:4443/sub-json/" in out

    seen = []
    monkeypatch.setattr(deploy, "package_bot_bundle", lambda root: b"tgz")
    monkeypatch.setattr(deploy, "call", lambda h, op, **args: seen.append(args))
    deploy._deploy_bot_if_enabled(custom, bot_secrets=None, web_base_path="/base/")
    assert seen[0]["subscription_base"] == "https://master.sally.test:4443/sub/"


@pytest.mark.parametrize("edit", ["none", "before", "sockopt", "conflict", "node_error"])
def test_switch_node_transport_restores_exact_outbound_when_write_xray_fails(plan, monkeypatch, edit):
    node = plan["nodes"][0]
    ib_old = templates.build_vless_tcp_inbound(node, private_key="key", public_key="pub", short_ids=["aa"])
    ib_old["id"] = 10
    ib_old["nodeId"] = 11
    current_ib = [copy.deepcopy(ib_old)]

    orig_outbound = templates.build_cascade_outbound(node, client_uuid="u1", public_key="pub", short_id="aa")
    orig_outbound["streamSettings"]["tcpSettings"] = {"customKeep": True}
    tpl_state = {"outbounds": [copy.deepcopy(orig_outbound)]}

    def fake_call(host, op, **args):
        if op == "vless":
            return copy.deepcopy(current_ib[0])
        if op == "update_vless":
            updated = copy.deepcopy(args["inbound"])
            updated["nodeId"] = 11
            current_ib[0] = updated
            if edit in ("before", "node_error") and updated["streamSettings"]["network"] == "xhttp":
                tpl_state["outbounds"][0]["streamSettings"]["sockopt"] = {"mark": 42}
                if edit == "node_error":
                    raise RuntimeError("node reply lost")
            return copy.deepcopy(updated)
        return {}

    monkeypatch.setattr(deploy, "call", fake_call)
    monkeypatch.setattr(deploy, "node_record", lambda n: {"id": 11})
    monkeypatch.setattr(guest, "api", lambda ep, *a: [copy.deepcopy(current_ib[0])] if ep == "inbounds/list" else {"status": "online"})
    monkeypatch.setattr(guest, "read_xray", lambda: (copy.deepcopy(tpl_state), "test"))

    writes = []

    def flaky_write(tpl, url):
        tpl_state["outbounds"] = copy.deepcopy(tpl["outbounds"])
        writes.append(copy.deepcopy(tpl["outbounds"][0]))
        if len(writes) == 1:
            stream = tpl_state["outbounds"][0]["streamSettings"]
            if edit == "sockopt":
                stream["sockopt"] = {"mark": 42}
            if edit == "conflict":
                stream["xhttpSettings"]["path"] = "/manual"
            raise RuntimeError("xray restart lost reply")

    monkeypatch.setattr(guest, "write_xray", flaky_write)
    expected = {
        "node_error": "node reply lost",
        "before": "cascade-germany",
        "conflict": "xhttpSettings",
    }.get(edit, "xray restart lost reply")
    with pytest.raises(RuntimeError, match=expected):
        deploy.switch_node_transport(plan, node, "xhttp")
    assert current_ib[0] == ib_old
    assert deploy.STATE_DB.load_plan() is None
    if edit == "conflict":
        assert len(writes) == 1
        assert tpl_state["outbounds"][0]["streamSettings"]["xhttpSettings"]["path"] == "/manual"
        return
    if edit in ("node_error", "before"):
        assert not writes
    if edit != "none":
        orig_outbound["streamSettings"]["sockopt"] = {"mark": 42}
    assert tpl_state["outbounds"][0] == orig_outbound


def test_web_preserves_existing_custom_site_index(plan, tmp_path, monkeypatch):
    www = tmp_path / "www" / "sally"
    monkeypatch.setattr(guest, "WWW_ROOT", www)
    monkeypatch.setattr(guest, "STATE", tmp_path / "state")
    monkeypatch.setattr(guest, "check_host", lambda *a, **k: "12")
    monkeypatch.setattr(guest, "replace_config", lambda *a, **k: None)
    monkeypatch.setattr(guest, "wait_https", lambda *a, **k: None)

    custom_site = www / plan["master"]["domain"] / "index.html"
    custom_site.parent.mkdir(parents=True)
    custom_site.write_text("<h1>My Custom Mirror</h1>", encoding="utf-8")

    guest.web(plan["master"], plan=plan, lab=True)
    assert custom_site.read_text(encoding="utf-8") == "<h1>My Custom Mirror</h1>"
    cascade_site = www / plan["nodes"][0]["cascade_domain"] / "index.html"
    assert cascade_site.is_file()


def test_configure_master_subscriptions_uses_custom_entry_port(plan, monkeypatch):
    custom = copy.deepcopy(plan)
    custom["master"]["ports"]["entry"] = 4443
    posted = []

    def fake_api(ep, data=None, method=None):
        if ep == "setting/update":
            posted.append(data)
        return {}

    monkeypatch.setattr(guest, "api", fake_api)
    monkeypatch.setattr(guest, "run", lambda *a, **k: "")
    monkeypatch.setattr(guest, "wait_panel", lambda: None)
    profile = {"Name": "Test", "ProxySites": ["domain:master.sally.test"]}
    guest.configure_master_subscriptions(custom, profile=profile)
    assert posted[0]["subURI"] == "https://master.sally.test:4443/sub/"
    assert posted[0]["subJsonURI"] == "https://master.sally.test:4443/sub-json/"


def test_install_does_not_start_bot_when_cascades_fail(tmp_path, monkeypatch):
    monkeypatch.setattr(deploy, "STATE_DB", model.StateDB(tmp_path / "deploy.sqlite"))
    plan = model.normalize_plan(
        {
            "version": 2,
            "lab": False,
            "master": model.make_master(ip="203.0.113.10", domain="master.example.com"),
            "nodes": [
                model.make_node(
                    node_id="de",
                    ip="198.51.100.11",
                    domain="de.example.com",
                    name="DE",
                    ssh_key="/root/.ssh/id_ed25519",
                )
            ],
            "extra_ips": [],
            "bot": {"host": "de", "subscription_base": ""},
            "artifacts": {"master_binary_sha256": "a" * 64},
        },
        lab=False,
    )
    monkeypatch.setattr(deploy, "ensure_artifacts", lambda p, include_master=True: {"master_binary_sha256": "a" * 64})
    monkeypatch.setattr(deploy, "_push_stock_archive", lambda n, lab=False: None)
    monkeypatch.setattr(deploy, "_register_node", lambda *a, **k: 1)
    monkeypatch.setattr(deploy, "_wait_nodes_online", lambda ids: None)
    monkeypatch.setattr(deploy, "_ensure_node_inbounds_on_master", lambda *a, **k: {"vless_id": 1})
    building = threading.Event()
    notified = threading.Event()
    seen = []

    def fail_cascades(*args):
        assert building.wait(3)
        raise RuntimeError("cascade boom")

    def record_message(message, **kwargs):
        if "cascade boom" in message and "сборк" in message and kwargs.get("flush"):
            notified.set()

    monkeypatch.setattr(deploy, "print", record_message, raising=False)
    monkeypatch.setattr(deploy, "_sync_master_cascades", fail_cascades)
    monkeypatch.setattr(deploy, "package_bot_bundle", lambda root: b"tgz")
    monkeypatch.setattr(guest, "create_bot_api_token", lambda: "tok-1")

    @deploy.contextlib.contextmanager
    def fake_conns(*a, **k):
        yield

    monkeypatch.setattr(deploy, "connections", fake_conns)
    ops = []

    def fake_call(host, op, **args):
        ops.append((op, args.get("start")))
        if op == "deploy_bot":
            building.set()
            seen.append(notified.wait(3))
        if op == "panel":
            return {"web_base_path": "/main/", "node_sync_token": "sync"}
        if op == "web":
            return {"ca": ""}
        if op == "configure_node_xray":
            return {"public_key": "pub", "short_id": "aa", "xhttp_path": ""}
        return {}

    monkeypatch.setattr(deploy, "call", fake_call)
    with pytest.raises(RuntimeError, match="cascade boom"):
        deploy.install(
            plan,
            passwords={"master": "pw1", "de": "pw2"},
            bot_secrets={"bot_token": "1:tok", "owner_id": 42},
        )
    assert ("deploy_bot", False) in ops
    assert not any(op == "start_bot" for op, _ in ops)
    assert deploy.STATE_DB.load_plan() is None
    assert seen == [True], "Ошибка должна появиться до завершения сборки"


@pytest.mark.parametrize("bad", [
    [], [{"protocol": "freedom", "settings": {}}],
    [{"settings": {"vnext": []}}], [{"settings": {"vnext": [{"users": []}]}}],
    [{"settings": {"id": ""}}], [{"streamSettings": None}], [{}, {}],
])
def test_missing_cascade_stops_before_writes(plan, monkeypatch, bad):
    node = plan["nodes"][0]
    ib = templates.build_vless_tcp_inbound(node, private_key="key", public_key="pub", short_ids=["aa"])
    calls = []

    def call(host, op, **args):
        calls.append(op)
        return args.get("inbound", ib)

    monkeypatch.setattr(deploy, "call", call)
    monkeypatch.setattr(deploy, "node_record", lambda n: {"id": 11})
    ob = templates.build_cascade_outbound(node, client_uuid="u", public_key="p", short_id="aa")
    rows = [{"tag": "direct"}, *[{**ob, **patch} for patch in bad]]
    monkeypatch.setattr(guest, "read_xray", lambda: ({"outbounds": rows}, "test"))
    monkeypatch.setattr(deploy, "sync_transport", lambda *a, **kw: pytest.fail("unexpected sync"))
    with pytest.raises(RuntimeError, match="cascade-germany"):
        deploy.switch_node_transport(plan, node, "xhttp")
    assert "update_vless" not in calls
    assert not deploy.STATE_DB.path.exists()
    assert node["transport"] == "tcp"


def test_snapshot_without_cascade_skips_master_template(monkeypatch):
    monkeypatch.setattr(guest, "read_xray", lambda: pytest.fail("unexpected template read"))
    assert deploy._snapshot_cascade_outbound({"id": "de", "cascade_domain": ""}) is None


def test_parallel_reports_error_before_slow_host_finishes(monkeypatch):
    notified = threading.Event()
    seen = []

    def report(message, **kwargs):
        if "fast" in message and "failed" in message and kwargs.get("flush"):
            notified.set()

    def work(host):
        if host["id"] == "fast":
            raise RuntimeError("failed")
        seen.append(notified.wait(2))
        raise RuntimeError("second failure")

    monkeypatch.setattr(deploy, "print", report, raising=False)
    with pytest.raises(RuntimeError) as err:
        deploy.parallel([{"id": "slow"}, {"id": "fast"}], work)
    assert seen == [True]
    assert "fast: failed" in str(err.value)
    assert "slow: second failure" in str(err.value)


@pytest.mark.parametrize("full", [False, True])
def test_preflight_stops_before_writes(plan, monkeypatch, full):
    ext = model.make_node(node_id="ext", ip="192.168.128.20", domain="ext.sally.test", name="Ext",
                          mode="existing", ssh_key="/key")
    plan = model.add_node_to_plan(plan, ext)
    deploy.STATE_DB.save_plan(plan)
    events = []

    def call(host, op, **kwargs):
        if host["id"] == "ext":
            raise RuntimeError("SSH down")
        if op != "preflight":
            events.append(op)

    monkeypatch.setattr(deploy, "call", call)
    monkeypatch.setattr(guest, "api", lambda ep, *a: [] if ep == "nodes/list" else events.append(ep))
    monkeypatch.setattr(deploy, "sync_sally_failover_profile", lambda p: events.append("sync"))
    with pytest.raises(RuntimeError, match="SSH down"):
        if full:
            deploy.uninstall(plan)
        else:
            deploy.remove_node(plan, "ext")
    assert events == []
    assert deploy.STATE_DB.pending_removal() is None


@pytest.mark.parametrize("full", [False, True])
@pytest.mark.parametrize("warning", [False, True])
def test_disconnect_after_preflight_resumes_from_sqlite(plan, monkeypatch, full, warning):
    ext = model.make_node(node_id="ext", ip="192.168.128.20", domain="ext.sally.test", name="Ext",
                          mode="existing", ssh_key="/key")
    plan = model.add_node_to_plan(plan, ext)
    deploy.STATE_DB.save_plan(plan)
    calls = []

    def call(host, op, **kwargs):
        calls.append((host["id"], op))
        if op == "detach_existing_node" and calls.count(("ext", op)) == 1:
            if warning:
                return {"warning": "connection lost"}
            raise RuntimeError("connection lost")
        return {}

    monkeypatch.setattr(deploy, "call", call)
    monkeypatch.setattr(guest, "api", lambda *a: [])
    monkeypatch.setattr(deploy, "sync_sally_failover_profile", lambda p: None)
    with pytest.raises(RuntimeError, match="connection lost"):
        if full:
            deploy.uninstall(plan)
        else:
            deploy.remove_node(plan, "ext")
    assert not any(op == "teardown" for _, op in calls)
    monkeypatch.setattr(deploy, "STATE_DB", model.StateDB(deploy.STATE_DB.path))
    assert deploy.STATE_DB.pending_removal()
    if full:
        deploy.uninstall(plan)
        assert deploy.STATE_DB.load_plan() is None
    else:
        deploy.remove_node(plan, "ext")
        assert calls.count(("master", "web")) == 1
        assert ext["id"] not in [n["id"] for n in deploy.STATE_DB.load_plan()["nodes"]]
    assert deploy.STATE_DB.pending_removal() is None


def test_menu_resume_preserves_cleanup_choice(plan, monkeypatch):
    deploy.STATE_DB.save_plan(plan)
    deploy.STATE_DB.save_plan(plan, step="cleanup:germany:1")
    calls = []
    monkeypatch.setattr(
        deploy,
        "remove_node",
        lambda p, nid, wipe_host=False, force_local=False: calls.append((nid, wipe_host, force_local)),
    )
    monkeypatch.setattr("builtins.input", lambda prompt: "1" if "продолжить" in prompt.lower() else "0")
    sally.run_manage_menu(plan)
    assert calls == [("germany", True, False)]


def test_detach_retry_preserves_first_snapshot(plan, monkeypatch):
    node = plan["nodes"][0]
    node.update(mode="existing", cascade_domain="", cascade_port=None)
    plan = model.normalize_plan(plan)
    deploy.STATE_DB.save_plan(plan)
    ibs = [{"id": 42, "nodeId": 77, "port": 443, "protocol": "vless", "tag": "in-443-tcp",
            "settings": {"clients": [{"email": "one"}]}}]

    def api(ep, *args):
        if ep == "nodes/list":
            return [{"id": 77, "name": node["id"], "address": node["domain"]}]
        if ep == "inbounds/list":
            return ibs.copy()
        if ep == "clients/get?email=one":
            return {"client": {"email": "one", "id": 32, "uuid": "private-value", "enable": True},
                    "inboundIds": [42]}
        if ep == "inbounds/del/42":
            ibs.clear()
            raise RuntimeError("reply lost")
        return {}

    monkeypatch.setattr(guest, "api", api)
    monkeypatch.setattr(deploy, "call", lambda *a, **k: {})
    monkeypatch.setattr(deploy, "sync_sally_failover_profile", lambda p: None)
    with pytest.raises(RuntimeError, match="reply lost"):
        deploy.remove_node(plan, node["id"])
    deploy.remove_node(plan, node["id"])
    assert deploy.STATE_DB.assignments(node)[0]["client_id"] == 32


@pytest.mark.parametrize("case", ["ok", "revoked", "disabled", "changed", "recreated", "wrong_node", "wrong_tag"])
def test_restore_only_confirmed_assignments(plan, monkeypatch, case):
    node = plan["nodes"][0]
    client = {"email": "one+two", "id": 5, "uuid": "test-key", "enable": True}
    link = {"tag": "in-443-tcp", "port": 443, "protocol": "vless", "email": client["email"],
            "fingerprint": guest.client_fingerprint(client, "vless"), "client_id": 5,
            "enabled": True, "inbound_id": 11}
    db = deploy.STATE_DB
    db.save_plan(plan, step="remove:germany:0", snapshot=(node, [link]))
    current = {"client": client, "inboundIds": []}
    if case == "disabled":
        client["enable"] = False
    if case == "changed":
        client["uuid"] = "replacement"
    if case == "recreated":
        client["id"] = 6
    if case == "wrong_node":
        node = {**node, "ip": "192.168.128.20"}
    mirrors = [{"id": 88, "nodeId": 7, "port": 443, "protocol": "vless",
                "tag": "other" if case == "wrong_tag" else "n7-in-443-tcp"}]
    attached = []

    def api(ep, payload=None):
        if ep == "inbounds/list":
            return mirrors
        if ep == "clients/get?email=one%2Btwo":
            return current
        assert ep == "clients/one%2Btwo/attach"
        attached.append(payload)
        current["inboundIds"] = payload["inboundIds"]
        return {}

    monkeypatch.setattr(guest, "api", api)
    monkeypatch.setattr(deploy, "call", lambda *a, **k: [] if case == "revoked" else [link])
    monkeypatch.setattr(deploy.time, "sleep", lambda delay: None)
    if case == "wrong_tag":
        with pytest.raises(RuntimeError, match="инбаунд"):
            deploy._restore_assignments(node, 7, lab=True)
        assert not attached
        return
    for _ in range(2):
        deploy._restore_assignments(node, 7, lab=True)
    assert attached == ([{"inboundIds": [88]}] if case == "ok" else [])
    db.save_plan(plan)
    assert db.assignments(plan["nodes"][0]) == []


@pytest.mark.parametrize("case", ["detached", "attached", "disabled", "invalid", "timeout", "lost", "missing"])
def test_cascade_requires_confirmed_vless_binding(plan, monkeypatch, case):
    node = plan["nodes"][0]
    email = "sally-cascade-" + node["id"]
    key = "12345678-1234-4234-8234-123456789abc"
    record = {"client": {"id": 13, "email": email, "uuid": "" if case == "invalid" else key,
                         "enable": case != "disabled"},
              "inboundIds": [50] if case == "attached" else []}
    writes = []

    def api(ep, payload=None):
        if ep == "inbounds/list":
            return [{"id": 50, "protocol": "vless", "port": node["ports"]["vless"]}]
        if ep.startswith("clients/get"):
            if case == "timeout":
                raise TimeoutError("timeout")
            if case == "missing" and not writes:
                raise RuntimeError("Obtain (record not found)")
            return record
        writes.append(ep)
        if case != "lost":
            record["inboundIds"] = payload["inboundIds"]
        return {}

    monkeypatch.setattr(guest, "api", api)
    if case in ("disabled", "invalid", "timeout", "lost"):
        with pytest.raises((RuntimeError, TimeoutError)):
            guest.add_cascade_client(node, client_uuid=key, email=email)
        if case != "lost":
            assert not writes
        return
    for _ in range(2):
        result = guest.add_cascade_client(node, client_uuid=key, email=email)
        assert result["uuid"] == key and record["inboundIds"] == [50]
    assert writes == {"missing": ["clients/add"], "attached": [], "detached": [f"clients/{email}/attach"]}[case]


def test_master_cascade_conflict_and_repair(plan, monkeypatch):
    node = plan["nodes"][0]
    email = "sally-cascade-" + node["id"]
    key = "12345678-1234-4234-8234-123456789abc"
    record = {"client": {"id": 33, "email": email, "enable": True, "uuid": key}, "inboundIds": []}
    monkeypatch.setattr(guest, "get_client", lambda e: record)
    monkeypatch.setattr(deploy, "call", lambda *a, **k: {"uuid": "different"})
    with pytest.raises(RuntimeError, match="UUID"):
        deploy._cascade_identity(node, 97, lab=True)
    assert not record["inboundIds"]
    monkeypatch.setattr(deploy, "call", lambda *a, **k: {"uuid": key})
    monkeypatch.setattr(guest, "api", lambda ep, data: record.update(data))
    assert deploy._cascade_identity(node, 97, lab=True) == key
    assert record["inboundIds"] == [97]


def test_remove_node_force_local_unblocks_dead_existing_node_and_stuck_checkpoint(plan, monkeypatch):
    ext = model.make_node(
        node_id="dead_ext",
        ip="192.168.128.44",
        domain="dead.sally.test",
        name="192.168.128.44",
        ssh_key="/root/.ssh/sally_lab",
        ports={"panel": 60256},
        mode="existing",
    )
    plan_ext = model.add_node_to_plan(plan, ext)
    deploy.STATE_DB.save_plan(plan_ext)
    ssh_seen = []

    @deploy.contextlib.contextmanager
    def fake_conns(nodes, **k):
        ssh_seen.extend(n["id"] for n in nodes)
        yield

    monkeypatch.setattr(deploy, "connections", fake_conns)
    monkeypatch.setattr(deploy, "call", lambda *a, **k: {})
    monkeypatch.setattr(deploy, "sync_sally_failover_profile", lambda p: None)
    monkeypatch.setattr(guest, "api", lambda ep, *a: [] if ep in ("inbounds/list", "nodes/list") else {})

    # 1. Direct force_local removes dead external node without SSH to it
    updated = deploy.remove_node(plan_ext, "dead_ext", wipe_host=False, force_local=True)
    assert ssh_seen == []
    assert "dead_ext" not in [n["id"] for n in updated["nodes"]]
    assert deploy.STATE_DB.pending_removal() is None

    # 2. Stuck cleanup checkpoint can also be cleared via force_local without SSH
    ssh_seen.clear()
    deploy.STATE_DB.save_plan(plan_ext, step="cleanup:dead_ext:1")
    updated2 = deploy.remove_node(plan_ext, "dead_ext", wipe_host=False, force_local=True)
    assert ssh_seen == []
    assert "dead_ext" not in [n["id"] for n in updated2["nodes"]]
    assert deploy.STATE_DB.pending_removal() is None


@pytest.mark.parametrize("resume", [False, True])
def test_uninstall_force_local_never_contacts_peers(plan, monkeypatch, resume):
    ext = model.make_node(node_id="ext", ip="192.168.128.45", domain="ext.sally.test",
                          name="External", ssh_key="/key", mode="existing")
    plan = model.add_node_to_plan(plan, ext)
    if resume:
        deploy.STATE_DB.save_plan(plan, step="uninstall")
    calls = []

    def teardown(h, op, **kwargs):
        calls.append((h["id"], op))
        if len(calls) == 1:
            raise RuntimeError("interrupted")

    monkeypatch.setattr(deploy, "connections", lambda *a, **k: pytest.fail("SSH attempted"))
    monkeypatch.setattr(deploy, "call", teardown)
    with pytest.raises(RuntimeError, match="interrupted"):
        deploy.uninstall(plan, force_local=True)
    assert deploy.STATE_DB.pending_removal()[1]["nodes"] == []
    deploy.uninstall(plan, force_local=True)
    assert calls == [("master", "teardown")] * 2
    assert deploy.STATE_DB.load_plan() is None


def test_restore_assignments_skips_deleted_client_and_restores_others(plan, monkeypatch):
    node = plan["nodes"][0]
    alive = {"email": "alive", "id": 10, "uuid": "uuid-alive", "enable": True}
    gone = {"email": "deleted", "id": 11, "uuid": "uuid-deleted", "enable": True}
    links = [
        {"tag": "in-443-tcp", "port": 443, "protocol": "vless", "email": gone["email"],
         "fingerprint": guest.client_fingerprint(gone, "vless"), "client_id": 11, "enabled": True, "inbound_id": 1},
        {"tag": "in-443-tcp", "port": 443, "protocol": "vless", "email": alive["email"],
         "fingerprint": guest.client_fingerprint(alive, "vless"), "client_id": 10, "enabled": True, "inbound_id": 1},
    ]
    deploy.STATE_DB.save_plan(plan, step="remove:germany:0", snapshot=(node, links))
    alive_rec = {"client": alive, "inboundIds": []}
    attached = []

    def api(ep, payload=None):
        if ep == "inbounds/list":
            return [{"id": 88, "nodeId": 7, "port": 443, "protocol": "vless", "tag": "n7-in-443-tcp"}]
        if ep == "clients/get?email=deleted":
            raise RuntimeError("Obtain (record not found)")
        if ep == "clients/get?email=alive":
            return alive_rec
        attached.append((ep, payload))
        alive_rec["inboundIds"] = payload["inboundIds"]
        return {}

    monkeypatch.setattr(guest, "api", api)
    monkeypatch.setattr(deploy, "call", lambda *a, **k: links)
    deploy._restore_assignments(node, 7, lab=True)
    assert attached == [("clients/alive/attach", {"inboundIds": [88]})]


def test_sync_slots_stored_in_state_dir_migrates_legacy_and_warns_without_sqlite(tmp_path, monkeypatch):
    state_dir = tmp_path / "state"
    etc_dir = tmp_path / "etc-x-ui"
    state_dir.mkdir()
    etc_dir.mkdir()
    monkeypatch.setattr(guest, "STATE", state_dir)
    monkeypatch.setattr(guest, "ETC_XUI", etc_dir)
    monkeypatch.setattr(guest.shutil, "which", lambda cmd: None)

    tok_name = "sally-node-sync-" + "a" * 32
    legacy = etc_dir / "sally-sync-203.0.113.10.json"
    legacy.write_text(json.dumps({"active": tok_name}), encoding="utf-8")

    path, slots = guest._sync_slots("203.0.113.10")
    assert path == state_dir / "sally-sync-203.0.113.10.json"
    assert path.is_file()
    assert not legacy.exists()
    assert slots == {"active": tok_name}

    node = model.make_node(
        node_id="fi", ip="198.51.100.20", domain="fi.example.com", name="198.51.100.20", mode="existing"
    )
    res = guest.detach_existing_node(node, master_ip="203.0.113.10", remove_rule=False)
    assert tok_name in res.get("warning", "")
    assert guest._sync_slots("203.0.113.10")[1] == {"retired": [tok_name]}

    # confirm_existing_node also propagates warning when SQLite DB is absent
    old_tok = "sally-node-sync-" + "b" * 32
    new_tok = "sally-node-sync-" + "c" * 32
    path.write_text(json.dumps({"active": old_tok, "pending": new_tok}), encoding="utf-8")
    res_confirm = guest.confirm_existing_node("203.0.113.10", new_tok)
    assert old_tok in res_confirm.get("warning", "")


def test_remove_node_force_local_disables_sync_even_when_wipe_host_true(plan, monkeypatch):
    api_calls = []

    def fake_api(ep, payload=None):
        api_calls.append((ep, payload))
        if ep == "nodes/list":
            return [{"id": 55, "name": "germany", "address": "germany.sally.test"}]
        if ep == "inbounds/list":
            return [{"id": 901, "nodeId": 55}]
        if ep == "xray/":
            return {"xraySetting": {"outbounds": [], "routing": {"rules": []}}, "testUrl": ""}
        if ep == "server/status":
            return {"xray": {"state": "running"}}
        return {}

    @deploy.contextlib.contextmanager
    def fake_conns(*a, **k):
        yield

    monkeypatch.setattr(deploy, "connections", fake_conns)
    monkeypatch.setattr(deploy, "call", lambda *a, **k: {})
    monkeypatch.setattr(deploy, "sync_sally_failover_profile", lambda p: None)
    monkeypatch.setattr(guest, "api", fake_api)

    deploy.remove_node(plan, "germany", wipe_host=True, force_local=True)
    endpoints = [ep for ep, _ in api_calls]
    assert ("nodes/setEnable/55", {"enable": False}) in api_calls
    assert endpoints.index("nodes/setEnable/55") < endpoints.index("inbounds/del/901")


@pytest.mark.parametrize("detach", [False, True])
def test_retry_retired_tokens(tmp_path, monkeypatch, detach):
    (tmp_path / "state").mkdir()
    monkeypatch.setattr(guest, "STATE", tmp_path / "state")
    monkeypatch.setattr(guest, "ETC_XUI", tmp_path)
    ip = "192.0.2.1"
    path, _ = guest._sync_slots(ip)
    old, new = ["sally-node-sync-" + c * 32 for c in "ab"]
    path.write_text(json.dumps({"active": old, "pending": new, "db_id": 1}))

    def retry():
        if detach:
            return guest.detach_existing_node({"ports": {"panel": 443}}, master_ip=ip, remove_rule=False)
        return guest.confirm_existing_node(ip, new)

    assert retry()["warning"]
    slots = guest._sync_slots(ip)[1]
    assert slots["retired"] == ([old, new] if detach else [old])
    assert "db_id" not in slots
    with closing(sqlite3.connect(tmp_path / "x-ui.db")) as db:
        db.execute("CREATE TABLE api_tokens (name, scope)")
        db.executemany("INSERT INTO api_tokens VALUES (?, 'node-sync')", [(old,), (new,)])
        db.commit()
        assert retry() == {}
        assert db.execute("SELECT name FROM api_tokens").fetchall() == ([] if detach else [(new,)])
    assert guest._sync_slots(ip)[1] == ({} if detach else {"active": new})


@pytest.mark.parametrize("resume", [False, True])
def test_local_remove_with_two_offline_nodes(plan, monkeypatch, resume):
    ops = []

    def call(host, op, **kwargs):
        ops.append((host["id"], op))
        if host["id"] != "master":
            raise RuntimeError("offline")

    monkeypatch.setattr(deploy, "call", call)
    monkeypatch.setattr(deploy, "sync_sally_failover_profile", lambda p: None)
    monkeypatch.setattr(guest, "api", lambda ep, *a: {
        "inbounds/list": [], "nodes/list": [],
        "xray/": {"xraySetting": {"outbounds": []}, "testUrl": ""},
        "server/status": {"xray": {"state": "running"}},
    }.get(ep, {}))
    if resume:
        deploy.STATE_DB.save_plan(plan, step="remove:germany:1")
    else:
        with pytest.raises(RuntimeError, match="offline"):
            deploy.remove_node(plan, "germany")
        assert deploy.STATE_DB.pending_removal() is None
        ops.clear()
    result = deploy.remove_node(plan, "germany", force_local=True)
    assert {h["id"] for h in result["nodes"]} == {"netherlands", "finland"}
    assert ops == [("master", "web"), ("master", "update_ufw_peers")]
    assert deploy.STATE_DB.pending_removal() is None
