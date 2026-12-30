"""Unit tests for the master orchestrator (install, add_node, remove_node, uninstall, failover)."""

import hashlib
import sys
import threading
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import guest
import model

import deploy


def _plan(lab=False, with_bot=True, single_node=False):
    nodes = [
        model.make_node(
            node_id="de",
            ip="192.168.128.11" if lab else "198.51.100.11",
            domain="germany.sally.test" if lab else "de.example.com",
            name="🇩🇪 Германия",
            ssh_key="/root/.ssh/id_ed25519",
            transport="tcp",
            hy2=False,
            cascade_domain="" if single_node else ("cascade-de.sally.test" if lab else "r-de.example.com"),
        )
    ]
    if not single_node:
        nodes.append(
            model.make_node(
                node_id="fi",
                ip="192.168.128.13" if lab else "198.51.100.13",
                domain="finland.sally.test" if lab else "fi.example.com",
                name="🇫🇮 Финляндия",
                ssh_key="/root/.ssh/id_ed25519",
                transport="tcp",
                hy2=True,
                cascade_domain="cascade-fi.sally.test" if lab else "r-fi.example.com",
            )
        )
    return model.normalize_plan(
        {
            "version": 2,
            "lab": lab,
            "master": model.make_master(
                ip="192.168.128.10" if lab else "203.0.113.10",
                domain="master.sally.test" if lab else "master.example.com",
                name="🇷🇺 Master",
                subscriptions=True,
            ),
            "nodes": nodes,
            "extra_ips": [],
            "bot": {"host": "fi" if (with_bot and not single_node) else None, "subscription_base": ""},
            "artifacts": {"master_binary_path": "", "master_binary_sha256": ""},
        },
        lab=lab,
    )


@pytest.mark.parametrize("fail_bot", [False, True])
def test_install_executes_in_strict_order(tmp_path, monkeypatch, fail_bot):
    records = {}
    monkeypatch.setattr(guest, "find_service_client", records.get)
    events = []
    phases = {op: threading.Barrier(3, timeout=3) for op in ("packages", "system", "panel", "web")}
    overlap = threading.Barrier(3, timeout=3)

    def fake_call(host, op, **args):
        events.append((host["id"], op))
        if op in phases:
            phases[op].wait()
        if op in ("deploy_bot", "configure_node_xray"):
            overlap.wait()
        if op == "deploy_bot" and fail_bot:
            raise RuntimeError("compose failed")
        if op == "inspect":
            return {"owned": False, "ready": False, "conflicts": [], "free_mb": 9000}
        if op == "panel":
            return {"web_base_path": "/main/" if host["id"] == "master" else "/", "node_sync_token": "tok-" + host["id"]}
        if op == "web":
            return {"ca": ""}
        if op == "configure_node_xray":
            return {
                "vless_inbound_id": 10,
                "hy2_inbound_id": 11 if host.get("hy2") else None,
                "public_key": "pub-" + host["id"],
                "short_id": "abcd1234",
                "xhttp_path": "",
            }
        if op == "add_cascade_client":
            records[args["email"]] = {
                "client": {"email": args["email"], "uuid": args["client_uuid"], "enable": True},
                "inboundIds": [{"de": 1, "fi": 2, "nl": 77}[host["id"]]],
            }
            return {"uuid": args["client_uuid"], "email": args["email"]}
        return {}

    api_calls = []

    def fake_api(endpoint, data=None, *, method=None):
        api_calls.append((endpoint, data))
        if endpoint == "nodes/list":
            return []
        if endpoint == "nodes/add":
            return {"id": 102 if data["name"] == "de" else 103}
        if endpoint == "inbounds/list":
            return [
                {"id": 1, "nodeId": 102, "port": 443, "protocol": "vless", "remark": "🇩🇪 Германия"},
                {"id": 2, "nodeId": 103, "port": 443, "protocol": "vless", "remark": "🇫🇮 Финляндия"},
                {"id": 3, "nodeId": 103, "port": 443, "protocol": "hysteria", "remark": "🇫🇮 Финляндия Игры"},
            ]
        if endpoint == "inbounds/add":
            return {"id": 200 + len(api_calls), "tag": f"in-{data['port']}-tcp"}
        if endpoint == "hosts/raw":
            return []
        if endpoint == "hosts/add":
            return {"id": 300 + len(api_calls)}
        if endpoint == "server/status":
            return {"xray": {"state": "running"}}
        if endpoint == "xray/":
            return {"xraySetting": "{}", "xray": {"state": "running"}}
        if endpoint == "sub-balancers/sally/data":
            return {"profiles": [], "hosts": []}
        return {}

    state_db = model.StateDB(tmp_path / "deploy.sqlite")
    monkeypatch.setattr(deploy, "STATE_DB", state_db)
    monkeypatch.setattr(deploy, "call", fake_call)
    monkeypatch.setattr(deploy, "ensure_artifacts", lambda plan: {"master_binary_sha256": "a" * 64})
    monkeypatch.setattr(deploy, "_push_stock_archive", lambda host, lab=False: None)
    monkeypatch.setattr(deploy, "package_bot_bundle", lambda repo_root: b"tgz")
    monkeypatch.setattr(deploy, "_wait_nodes_online", lambda node_ids: None)
    monkeypatch.setattr(deploy, "_master_x25519", lambda: ("priv", "pub"))
    monkeypatch.setattr(guest, "api", fake_api)
    monkeypatch.setattr(guest, "create_bot_api_token", lambda: "bot-api-tok")
    monkeypatch.setattr(guest, "STATE", tmp_path / "state")
    (tmp_path / "state").mkdir(parents=True)

    plan = _plan(lab=False, with_bot=True)
    if fail_bot:
        with pytest.raises(RuntimeError, match="compose failed"):
            deploy.install(plan, passwords={}, bot_secrets={"bot_token": "999:tok", "owner_id": 42})
        assert state_db.load_plan() is None
        assert not any(op == "complete" for _, op in events)
        return
    deploy.install(
        plan,
        passwords={"master": "pw", "de": "pw", "fi": "pw"},
        bot_secrets={"bot_token": "999:tok", "owner_id": 42},
    )

    ops = [op for _, op in events]
    assert ops.index("packages") < ops.index("system") < ops.index("panel") < ops.index("web")
    assert ops.index("configure_node_xray") < ops.index("add_cascade_client") < ops.index("complete")
    assert state_db.load_plan()["master"]["domain"] == "master.example.com"


def test_sync_sally_failover_profile_orders_hy2_last_and_skips_under_two(tmp_path, monkeypatch):
    state_dir = tmp_path / "state"
    state_dir.mkdir()
    monkeypatch.setattr(guest, "STATE", state_dir)
    saved = []

    def fake_api_multi(endpoint, data=None, *, method=None):
        if endpoint == "sub-balancers/sally/data":
            return {
                "profiles": [],
                "hosts": [
                    {"kind": "host", "id": 11, "inboundId": 2, "remark": "🇫🇮 Финляндия Игры", "address": "fi.example.com", "port": 443},
                    {"kind": "host", "id": 10, "inboundId": 1, "remark": "🇩🇪 Германия", "address": "de.example.com", "port": 443},
                    {"kind": "host", "id": 12, "inboundId": 3, "remark": "🇫🇮 Финляндия", "address": "fi.example.com", "port": 443},
                    {"kind": "host", "id": 20, "inboundId": 7, "remark": "🇷🇺 Запас Германия", "address": "r-de.example.com", "port": 443},
                    {"kind": "host", "id": 21, "inboundId": 8, "remark": "🇷🇺 Запас Финляндия", "address": "r-fi.example.com", "port": 443},
                ],
            }
        if endpoint == "sub-balancers/sally/save":
            saved.append(data)
            return {"id": 1}
        return {}

    monkeypatch.setattr(guest, "api", fake_api_multi)
    plan = _plan(lab=False)
    deploy.sync_sally_failover_profile(plan)
    assert len(saved) == 1
    assert saved[0]["strategy"] == "failover"
    assert saved[0]["enabled"] is True
    assert saved[0]["sortOrder"] >= 1
    # HY2 host (id=11) must be placed at the END of primary!
    assert saved[0]["primary"] == [10, 12, 11]
    assert saved[0]["reserve"] == [20, 21]

    # Single endpoint (<2 total) must NOT attempt to save an enabled profile.
    saved.clear()

    def fake_api_single(endpoint, data=None, *, method=None):
        if endpoint == "sub-balancers/sally/data":
            return {
                "profiles": [],
                "hosts": [
                    {"kind": "host", "id": 10, "inboundId": 1, "remark": "🇩🇪 Германия", "address": "de.example.com", "port": 443},
                ],
            }
        if endpoint == "sub-balancers/sally/save":
            saved.append(data)
            return {}
        return {}

    monkeypatch.setattr(guest, "api", fake_api_single)
    res = deploy.sync_sally_failover_profile(_plan(lab=False, single_node=True))
    assert res is None
    assert saved == []


def test_failover_shrinks_then_removes_with_revision(monkeypatch):
    profile = {
        "id": 9,
        "revision": 3,
        "remark": "Автовыбор",
        "enabled": True,
        "primary": [10, 11],
        "reserve": [],
        "clients": [7],
    }
    data = {"hosts": [{"kind": "host", "address": "de.example.com", "id": 10}], "profiles": [profile]}
    calls = []

    def api(endpoint, payload=None):
        if endpoint == "sub-balancers/sally/data":
            return data
        calls.append((endpoint, payload))

    monkeypatch.setattr(guest, "api", api)
    deploy.sync_sally_failover_profile({"nodes": [{"domain": "de.example.com"}]})
    assert calls.pop() == ("sub-balancers/sally/save", {**profile, "enabled": False})
    profile.update(enabled=False, revision=4)
    deploy.sync_sally_failover_profile({"nodes": []})
    assert calls.pop() == ("sub-balancers/sally/remove", {"id": 9, "revision": 4})


def test_add_node_updates_peer_ufw_and_cascade(tmp_path, monkeypatch):
    records = {}
    monkeypatch.setattr(guest, "find_service_client", records.get)
    events = []

    def fake_call(host, op, **args):
        events.append((host["id"], op, args.get("trusted")))
        if op == "panel":
            return {"web_base_path": "/", "node_sync_token": "tok-nl"}
        if op == "web":
            return {"ca": ""}
        if op == "configure_node_xray":
            return {"vless_inbound_id": 15, "hy2_inbound_id": None, "public_key": "pub-nl", "short_id": "1234", "xhttp_path": "/api/v2/abc"}
        if op == "add_cascade_client":
            records[args["email"]] = {
                "client": {"email": args["email"], "uuid": args["client_uuid"], "enable": True},
                "inboundIds": [{"de": 1, "fi": 2, "nl": 77}[host["id"]]],
            }
            return {"uuid": args["client_uuid"], "email": args["email"]}
        return {}

    state_db = model.StateDB(tmp_path / "deploy.sqlite")
    plan = _plan(lab=False, with_bot=False)
    state_db.save_plan(plan)

    monkeypatch.setattr(deploy, "STATE_DB", state_db)
    monkeypatch.setattr(deploy, "call", fake_call)
    monkeypatch.setattr(deploy, "ensure_artifacts", lambda p, include_master=True: {"master_binary_sha256": ""})
    updated_settings = []

    def fake_api(ep, data=None, method=None):
        if ep in ("nodes/list", "hosts/raw"):
            return []
        if ep == "inbounds/list":
            return [{"id": 77, "nodeId": 99, "port": 443, "protocol": "vless"}]
        if ep == "server/status":
            return {"xray": {"state": "running"}}
        if ep == "xray/":
            return {
                "xraySetting": (
                    '{"outbounds":[{"tag":"direct","protocol":"freedom"},{"tag":"cascade-de","protocol":"vless"}],'
                    '"routing":{"rules":[{"outboundTag":"cascade-de","inboundTag":["in-14443-tcp"]}]}}'
                )
            }
        if ep == "xray/update":
            updated_settings.append(data)
            return {}
        return {"id": 99, "tag": "in-14445-tcp"}

    monkeypatch.setattr(deploy, "_push_stock_archive", lambda h, lab=False: None)
    monkeypatch.setattr(deploy, "_wait_nodes_online", lambda ids: None)
    monkeypatch.setattr(deploy, "_master_x25519", lambda: ("priv", "pub"))
    monkeypatch.setattr(deploy, "sync_sally_failover_profile", lambda p: None)
    monkeypatch.setattr(guest, "api", fake_api)

    nl = model.make_node(
        node_id="nl",
        ip="198.51.100.12",
        domain="nl.example.com",
        name="🇳🇱 Нидерланды",
        ssh_key="/root/.ssh/id_ed25519",
        transport="xhttp",
        cascade_domain="r-nl.example.com",
    )
    updated = deploy.add_node(plan, nl, password="pw")
    assert any(n["id"] == "nl" for n in updated["nodes"])
    ufw_updates = [hid for hid, op, _ in events if op == "update_ufw_peers"]
    assert set(ufw_updates) == {"master", "de", "fi"}
    assert any(hid == "master" and op == "web" for hid, op, _ in events)
    assert updated_settings
    assert "cascade-de" in updated_settings[-1]["xraySetting"]
    assert "cascade-nl" in updated_settings[-1]["xraySetting"]


def test_remove_node_detach_vs_wipe(tmp_path, monkeypatch):
    events = []
    api_log = []

    def fake_call(host, op, **args):
        events.append((host["id"], op))
        return {}

    def fake_api(ep, data=None, method=None):
        api_log.append(ep)
        if ep == "nodes/list":
            return [{"id": 5, "name": "de", "address": "de.example.com"}]
        if ep == "clients/get?email=one":
            return {"client": {"id": 32, "email": "one", "uuid": "private-value", "enable": True},
                    "inboundIds": [10]}
        if ep == "inbounds/list":
            return [
                {"id": 10, "nodeId": 5, "port": 443, "tag": "n5-in-443-tcp", "protocol": "vless",
                 "settings": {"clients": [{"email": "one"}]}},
                {"id": 20, "nodeId": None, "port": 14443, "protocol": "vless"},
            ]
        if ep == "hosts/raw":
            return []
        return {"xraySetting": "{}", "xray": {"state": "running"}}

    state_db = model.StateDB(tmp_path / "deploy.sqlite")
    plan = _plan(lab=False, with_bot=False)
    state_db.save_plan(plan)

    monkeypatch.setattr(deploy, "STATE_DB", state_db)
    monkeypatch.setattr(deploy, "call", fake_call)
    monkeypatch.setattr(deploy, "sync_sally_failover_profile", lambda p: None)
    monkeypatch.setattr(guest, "api", fake_api)

    after_detach = deploy.remove_node(plan, "de", wipe_host=False)
    assert [n["id"] for n in after_detach["nodes"]] == ["fi"]
    assert ("de", "teardown") not in events
    assert api_log.index("nodes/setEnable/5") < api_log.index("inbounds/del/10")
    node = plan["nodes"][0]
    saved = model.StateDB(state_db.path).assignments(node)
    assert len(saved) == 1
    assert saved[0]["client_id"] == 32 and saved[0]["inbound_id"] == 10
    assert saved[0]["tag"] == "in-443-tcp"
    assert "private-value" not in repr(saved)
    assert not state_db.assignments({**node, "domain": "other.example.com"})
    assert api_log.index("inbounds/del/10") < api_log.index("nodes/del/5")
    assert "inbounds/del/20" in api_log

    events.clear()
    api_log.clear()
    state_db.save_plan(plan)
    after_wipe = deploy.remove_node(plan, "de", wipe_host=True)
    assert [n["id"] for n in after_wipe["nodes"]] == ["fi"]
    assert ("de", "teardown") in events


def test_uninstall_tears_down_nodes_before_master_and_clears_state(tmp_path, monkeypatch):
    order = []
    state_db = model.StateDB(tmp_path / "deploy.sqlite")
    plan = _plan(lab=False, with_bot=False)
    state_db.save_plan(plan)

    monkeypatch.setattr(deploy, "STATE_DB", state_db)
    monkeypatch.setattr(deploy, "call", lambda host, op, **args: order.append((host["id"], op)) or {})

    deploy.uninstall(plan)
    assert order[-1] == ("master", "teardown")
    assert {h for h, op in order[:-1] if op == "teardown"} == {"de", "fi"}
    assert state_db.load_plan() is None


def test_ensure_artifacts_rejects_bad_sha256_and_supports_local_binary(tmp_path, monkeypatch):
    cache_dir = tmp_path / "cache"
    cache_dir.mkdir()
    stock = cache_dir / "panel.tgz"
    stock.write_bytes(b"stock-3xui")
    stock_sha = hashlib.sha256(b"stock-3xui").hexdigest()

    local_bin = tmp_path / "x-ui-local"
    local_bin.write_bytes(b"\x7fELF-sally")
    good_sha = hashlib.sha256(b"\x7fELF-sally").hexdigest()

    monkeypatch.setattr(guest, "CACHE", cache_dir)
    monkeypatch.setattr(guest, "ARCHIVE_SHA", stock_sha)

    plan = _plan(lab=False)
    plan["artifacts"]["master_binary_path"] = str(local_bin)
    plan["artifacts"]["master_binary_sha256"] = "0" * 64
    with pytest.raises(ValueError, match="SHA-256"):
        deploy.ensure_artifacts(plan)

    plan["artifacts"]["master_binary_sha256"] = good_sha
    res = deploy.ensure_artifacts(plan)
    assert res["master_binary_sha256"] == good_sha
    assert (cache_dir / "x-ui-sally").read_bytes() == b"\x7fELF-sally"


def test_install_lab_ca_bundle_preserves_existing_certs(tmp_path, monkeypatch):
    state_dir = tmp_path / "state"
    state_dir.mkdir()
    (state_dir / "ca.pem").write_text("EXISTING-CA-PEM\n", encoding="utf-8")
    monkeypatch.setattr(guest, "STATE", state_dir)
    monkeypatch.setattr(guest, "SYSTEMD_DIR", tmp_path / "systemd")
    monkeypatch.setattr(guest, "run", lambda *a, **k: "")
    monkeypatch.setattr(guest, "wait_panel", list)
    monkeypatch.setattr(deploy.ssl, "PEM_cert_to_DER_cert", lambda pem: b"der")

    deploy._install_lab_ca_bundle(["NEW-NODE-CA-PEM"])
    text = (state_dir / "ca.pem").read_text(encoding="utf-8")
    assert "EXISTING-CA-PEM" in text
    assert "NEW-NODE-CA-PEM" in text


def test_ensure_node_inbounds_raises_if_sync_fails(monkeypatch):
    monkeypatch.setattr(guest, "api", lambda ep, data=None, method=None: [])
    monkeypatch.setattr(deploy.time, "sleep", lambda _: None)
    node = _plan(lab=False)["nodes"][0]
    with pytest.raises(RuntimeError, match="инбаунд"):
        deploy._ensure_node_inbounds_on_master(node, 1)


def test_remove_node_detach_does_not_open_ssh_to_dead_target(tmp_path, monkeypatch):
    connected_ids = []

    class FakeConn:
        def __init__(self, hosts, lab=False):
            connected_ids.extend(h["id"] for h in hosts)

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    state_db = model.StateDB(tmp_path / "deploy.sqlite")
    plan = _plan(lab=False, with_bot=False)
    state_db.save_plan(plan)
    monkeypatch.setattr(deploy, "STATE_DB", state_db)
    monkeypatch.setattr(deploy, "connections", FakeConn)
    monkeypatch.setattr(deploy, "call", lambda h, op, **kw: {})
    monkeypatch.setattr(deploy, "sync_sally_failover_profile", lambda p: None)
    monkeypatch.setattr(guest, "api", lambda ep, data=None, method=None: [] if ep in ("nodes/list", "inbounds/list", "hosts/raw") else {"xraySetting": "{}", "xray": {"state": "running"}})

    deploy.remove_node(plan, "de", wipe_host=False)
    assert "de" not in connected_ids
    assert connected_ids == ["fi"]


def test_ensure_artifacts_requires_sha256_in_prod_and_add_node_skips_master(tmp_path, monkeypatch):
    cache_dir = tmp_path / "cache"
    cache_dir.mkdir()
    stock = cache_dir / "panel.tgz"
    stock.write_bytes(b"stock-3xui")
    stock_sha = hashlib.sha256(b"stock-3xui").hexdigest()
    monkeypatch.setattr(guest, "CACHE", cache_dir)
    monkeypatch.setattr(guest, "ARCHIVE_SHA", stock_sha)

    plan = _plan(lab=False)
    # include_master=False must succeed even without any master binary
    res = deploy.ensure_artifacts(plan, include_master=False)
    assert res == {"master_binary_sha256": ""}

    # include_master=True in prod without SHA-256 and without sidecar must fail
    monkeypatch.setattr(deploy, "_fetch_sha256_sidecar", lambda url, token="": "")
    with pytest.raises(ValueError, match="SHA-256"):
        deploy.ensure_artifacts(plan, include_master=True)


def test_sync_sally_failover_tracks_renamed_profile_by_id(tmp_path, monkeypatch):
    state_dir = tmp_path / "state"
    state_dir.mkdir()
    monkeypatch.setattr(guest, "STATE", state_dir)

    saved = []
    profiles_state = []
    hosts_list = [
        {"kind": "host", "id": 10, "inboundId": 1, "remark": "🇩🇪 Германия", "address": "de.example.com", "port": 443},
        {"kind": "host", "id": 12, "inboundId": 2, "remark": "🇫🇮 Финляндия", "address": "fi.example.com", "port": 443},
    ]

    def fake_api(endpoint, data=None, *, method=None):
        if endpoint == "sub-balancers/sally/data":
            return {"profiles": list(profiles_state), "hosts": hosts_list}
        if endpoint == "sub-balancers/sally/save":
            saved.append(data)
            return {"id": data["id"] or 7, "revision": data["revision"] + 1}
        return {}

    monkeypatch.setattr(guest, "api", fake_api)
    plan = _plan(lab=False)

    # First sync creates profile with id=7 and saves its id in state.
    deploy.sync_sally_failover_profile(plan)
    assert saved[-1]["id"] == 0
    assert saved[-1]["remark"] == "Автовыбор"

    # Owner renames profile in 3x-ui to "⚡ Автовыбор" and assigns clients [1, 2].
    profiles_state.append(
        {
            "id": 7,
            "remark": "⚡ Автовыбор",
            "enabled": True,
            "sortOrder": 1,
            "strategy": "failover",
            "primary": [10, 12],
            "reserve": [],
            "clients": [1, 2],
            "revision": 2,
        }
    )

    # Second sync must update id=7 and preserve its renamed remark & clients.
    deploy.sync_sally_failover_profile(plan)
    assert saved[-1]["id"] == 7
    assert saved[-1]["remark"] == "⚡ Автовыбор"
    assert saved[-1]["clients"] == [1, 2]


def test_sync_sally_failover_respects_manual_disable_vs_auto_disable(tmp_path, monkeypatch):
    state_dir = tmp_path / "state"
    state_dir.mkdir()
    monkeypatch.setattr(guest, "STATE", state_dir)

    saved = []
    profiles_state = [
        {
            "id": 9,
            "remark": "Автовыбор",
            "enabled": False,  # Manually disabled by owner!
            "sortOrder": 1,
            "strategy": "failover",
            "primary": [10, 12],
            "reserve": [],
            "clients": [1],
            "revision": 3,
        }
    ]
    hosts_list = [
        {"kind": "host", "id": 10, "inboundId": 1, "remark": "🇩🇪 Германия", "address": "de.example.com", "port": 443},
        {"kind": "host", "id": 12, "inboundId": 2, "remark": "🇫🇮 Финляндия", "address": "fi.example.com", "port": 443},
    ]

    def fake_api(endpoint, data=None, *, method=None):
        if endpoint == "sub-balancers/sally/data":
            return {"profiles": list(profiles_state), "hosts": list(hosts_list)}
        if endpoint == "sub-balancers/sally/save":
            saved.append(data)
            profiles_state[0] = {**data, "id": 9, "revision": data["revision"] + 1}
            return {"id": 9, "revision": data["revision"] + 1}
        return {}

    monkeypatch.setattr(guest, "api", fake_api)
    plan = _plan(lab=False)

    # 1. Manually disabled profile must STAY disabled when syncing with 2+ endpoints.
    deploy.sync_sally_failover_profile(plan)
    assert saved[-1]["enabled"] is False

    # 2. Owner enables profile -> drops to 1 endpoint (script auto-disables) -> 2nd returns (script re-enables).
    profiles_state[0]["enabled"] = True
    hosts_list.pop()  # Only 1 endpoint left
    deploy.sync_sally_failover_profile(_plan(lab=False, single_node=True))
    assert saved[-1]["enabled"] is False

    hosts_list.append(
        {"kind": "host", "id": 12, "inboundId": 2, "remark": "🇫🇮 Финляндия", "address": "fi.example.com", "port": 443}
    )
    deploy.sync_sally_failover_profile(plan)
    assert saved[-1]["enabled"] is True


def test_uninstall_retry_skips_completed_nodes(tmp_path, monkeypatch):
    state = model.StateDB(tmp_path / "deploy.sqlite")
    monkeypatch.setattr(deploy, "STATE_DB", state)
    plan = _plan(with_bot=False)
    state.save_plan(plan)
    done = []

    def call(host, op, **args):
        if op == "teardown":
            done.append(host["id"])
            if done == ["de", "fi"]:
                raise RuntimeError("lost")

    monkeypatch.setattr(deploy, "call", call)
    with pytest.raises(RuntimeError, match="lost"):
        deploy.uninstall(plan)
    deploy.uninstall(state.load_plan())
    assert done == ["de", "fi", "fi", "master"]
