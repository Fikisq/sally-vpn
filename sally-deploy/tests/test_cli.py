"""Unit tests for the simplified interactive wizard and interactive management menu."""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import guest
import model
import sally

import deploy


@pytest.mark.parametrize("args", [
    ["--uninstall"], ["--remove-node", "de"], ["--add-node", "node.json"],
    ["--plan", "plan.json"], [],
])
def test_lab_refuses_production_plan(monkeypatch, args):
    monkeypatch.setattr(deploy.STATE_DB, "load_plan", lambda: {"lab": False})
    with pytest.raises(SystemExit, match="Режим запуска"):
        sally.main(["--lab", "--yes-lab", *args])


def _feed(monkeypatch, answers, passwords=None):
    it = iter(answers)
    pw_it = iter(passwords or ["SecretPass123!"])
    monkeypatch.setattr("builtins.input", lambda prompt="": next(it))
    monkeypatch.setattr("getpass.getpass", lambda prompt="": next(pw_it))


def test_fresh_wizard_defaults_and_cascades_at_end(monkeypatch):
    monkeypatch.setenv("SSH_CONNECTION", "198.51.100.77 54321 203.0.113.10 2222")
    prompts = []
    # Master -> ports defaults -> subscriptions yes -> common creds -> UFW trusted no ->
    # Add node 1 (y) -> Add node 2 (y) -> Add another (default n) ->
    # Bot on Node 2 -> Cascades at the end (yes, both nodes) -> confirm yes
    answers = [
        "203.0.113.10",        # master IP
        "master.example.com",  # master domain
        "1",                   # master decoy theme (1=minimal)
        "",                    # master binary local path (empty -> GitHub default)
        "a" * 64,              # master binary SHA-256
        "",                    # master inbound port [443]
        "",                    # master caddy port [9443]
        "",                    # master panel port [2053]
        "",                    # master sub port [2096]
        "",                    # subscriptions (y/n, default y) -> True
        "",                    # common login (y/n, default y) -> True
        "admin",               # login
        "",                    # common password (y/n, default y) -> True
        "",                    # extra trusted IPs (y/n, default n) -> False
        # Node 1
        "y",                   # add foreign node? (y/n, default n)
        "198.51.100.11",       # node1 IP
        "1",                   # mode: 1=managed
        "de",                  # node1 id
        "root",                # ssh_user
        "22",                  # ssh_port
        "/root/.ssh/id_ed25519",  # ssh_key
        "de.example.com",      # domain
        "🇩🇪 Германия",         # name
        "1",                   # transport: 1=tcp
        "n",                   # hy2 (y/n, default n)
        "n",                   # change node ports (y/n, default n)
        # Node 2
        "y",                   # add another node? (y/n, default n)
        "198.51.100.12",       # node2 IP
        "1",                   # mode: 1=managed
        "nl",                  # node2 id
        "root",                # ssh_user
        "22",                  # ssh_port
        "/root/.ssh/id_ed25519",  # ssh_key
        "nl.example.com",      # domain
        "🇳🇱 Нидерланды",       # name
        "2",                   # transport: 2=xhttp
        "y",                   # hy2 (y/n, default n)
        "n",                   # change node ports (y/n, default n)
        # End nodes (default n)
        "",
        # Bot placement: 0=skip, 1=master, 2=de, 3=nl
        "3",
        "0",                   # invalid OWNER_ID=0 -> rejected and re-prompted!
        "123456789",           # valid OWNER_ID
        # Cascades asked at the END
        "y",                   # enable cascades?
        "y",                   # cascade for de?
        "r-de.example.com",    # cascade domain for de
        "n",                   # cascade for nl?
        # Confirm plan
        "y",
    ]
    it = iter(answers)
    pw_it = iter(["PanelPass!", "999:tg-secret-token"])
    monkeypatch.setattr("builtins.input", lambda prompt="": prompts.append(prompt) or next(it))
    monkeypatch.setattr("getpass.getpass", lambda prompt="": next(pw_it))

    plan, passwords, bot_secrets = sally.run_fresh_wizard(lab=False)
    assert any("(y/n, default y)" in p for p in prompts)
    assert any("(y/n, default n)" in p for p in prompts)
    assert any("(default 443)" in p for p in prompts)
    assert any("(default admin)" in p for p in prompts)
    assert not any("Порт SSH мастер" in p or "Название мастер" in p for p in prompts)
    assert plan["master"]["ssh_port"] == 2222
    assert plan["artifacts"]["master_binary_sha256"] == "a" * 64
    assert plan["master"]["subscriptions"] is True
    assert plan["master"]["ports"] == model.DEFAULT_MASTER_PORTS
    assert [n["transport"] for n in plan["nodes"]] == ["tcp", "xhttp"]
    assert [n["hy2"] for n in plan["nodes"]] == [False, True]
    assert plan["nodes"][0]["cascade_domain"] == "r-de.example.com"
    assert plan["nodes"][1]["cascade_domain"] == ""
    assert plan["bot"]["host"] == "nl"
    assert bot_secrets == {"bot_token": "999:tg-secret-token", "owner_id": 123456789}
    assert passwords["master"] == "PanelPass!"


def test_fresh_wizard_prompts_subscription_base_when_subs_disabled(monkeypatch):
    monkeypatch.delenv("SSH_CONNECTION", raising=False)
    monkeypatch.setattr(guest, "run", lambda *a, **k: "")
    answers = [
        "203.0.113.10",
        "master.example.com",
        "1",
        "",
        "b" * 64,
        "", "", "", "",
        "n",                   # subscriptions = False!
        "",                    # common login -> True
        "admin",
        "",                    # common password -> True
        "n",                   # extra trusted IPs
        # 1 node
        "y",                   # add foreign node?
        "198.51.100.11",
        "1",                   # mode: 1=managed
        "de",
        "root", "22", "/root/.ssh/id_ed25519",
        "de.example.com",
        "🇩🇪 Германия",
        "1", "n", "n",
        "",                    # end nodes (default n)
        "1",                   # bot on master
        "777",                 # OWNER_ID
        "https://ext.example.com/sub/",  # required SUBSCRIPTION_BASE!
        "n",                   # cascades
        "y",                   # confirm
    ]
    _feed(monkeypatch, answers, passwords=["PanelPass!", "888:tok"])
    plan, _, _ = sally.run_fresh_wizard(lab=False)
    assert plan["master"]["ssh_port"] == 22
    assert plan["master"]["subscriptions"] is False
    assert plan["bot"]["host"] == "master"
    assert plan["bot"]["subscription_base"] == "https://ext.example.com/sub/"


def test_existing_plan_shows_eight_menu_items(monkeypatch, capsys):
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
                    name="🇩🇪 Германия",
                    ssh_key="/root/.ssh/id_ed25519",
                )
            ],
            "extra_ips": [],
            "bot": {"host": "de", "subscription_base": ""},
            "artifacts": {},
        },
        lab=False,
    )
    _feed(monkeypatch, ["0"])  # exit menu immediately
    sally.run_manage_menu(plan)
    out = capsys.readouterr().out
    assert "5. Добавить ноду" in out
    assert "6. Удалить одну ноду" in out
    assert "8. Удалить всю инфраструктуру" in out
    assert all(f"{i}." in out for i in range(1, 9))


def test_remove_bot_node_requires_extra_confirmation_and_uninstall_requires_delete(monkeypatch, capsys, tmp_path):
    monkeypatch.setattr(sally, "SHORTCUT", tmp_path / "sally")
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
                    name="🇩🇪 Германия",
                    ssh_key="/root/.ssh/id_ed25519",
                )
            ],
            "extra_ips": [],
            "bot": {"host": "de", "subscription_base": ""},
            "artifacts": {},
        },
        lab=False,
    )
    removed = []
    uninstalled = []
    monkeypatch.setattr(deploy, "remove_node", lambda p, nid, wipe_host=False: removed.append((nid, wipe_host)) or p)
    monkeypatch.setattr(deploy, "uninstall", lambda p: uninstalled.append(True))

    # Choose 6 (remove node) -> select 1 (de, which hosts bot) -> decline bot warning -> cancelled
    _feed(monkeypatch, ["6", "1", "n", "0"])
    sally.run_manage_menu(plan)
    assert removed == []
    assert "бот" in capsys.readouterr().out.lower()

    # Choose 8 (uninstall) -> wrong word -> cancelled
    _feed(monkeypatch, ["8", "yes", "0"])
    sally.run_manage_menu(plan)
    assert uninstalled == []

    # Choose 8 (uninstall) -> exact DELETE -> runs uninstall
    _feed(monkeypatch, ["8", "DELETE"])
    sally.run_manage_menu(plan)
    assert uninstalled == [True]
    assert guest is not None


def test_fresh_wizard_supports_attaching_existing_3xui_node(monkeypatch):
    monkeypatch.delenv("SSH_CONNECTION", raising=False)
    monkeypatch.setattr(guest, "run", lambda *a, **k: "")
    answers = [
        "203.0.113.10",        # master IP
        "master.example.com",  # master domain
        "1",                   # decoy theme
        "",                    # local bin
        "a" * 64,              # sha256
        "", "", "", "",        # default master ports
        "",                    # subscriptions default y
        "",                    # common login default y
        "admin",
        "",                    # common pw default y
        "n",                   # extra IPs
        # Existing node
        "y",                   # add foreign node?
        "198.51.100.20",       # IP
        "2",                   # mode: 2=existing 3x-ui
        "finland",             # id
        "root",                # ssh_user
        "22",                  # ssh_port
        "/root/.ssh/id_ed25519",  # ssh_key
        "fi.example.com",      # domain
        "🇫🇮 Финляндия",        # name
        "60256",               # external panel port
        "/secret/",            # base path
        "",                    # add another node? default n
        "0",                   # bot: skip
        "y",                   # confirm plan
    ]
    _feed(monkeypatch, answers, passwords=["PanelPass!"])
    plan, passwords, _ = sally.run_fresh_wizard(lab=False)
    assert len(plan["nodes"]) == 1
    n = plan["nodes"][0]
    assert n["mode"] == "existing"
    assert n["ports"]["panel"] == 60256
    assert n["panel_base_path"] == "/secret/"
    assert "finland" not in passwords
