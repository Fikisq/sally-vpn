"""Unit tests for the redesigned sally-deploy plan model and SQLite state."""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import model


@pytest.mark.parametrize("host", ["bad host", "example.com:foo", "example.com:70000",
                                  "example.com:0", "example.com:", "999.1.1.1"])
def test_subscription_base_invalid_host_or_port(host):
    with pytest.raises(ValueError):
        model._check_subscription_base(f"https://{host}/sub/")


def _sample_prod_plan():
    return {
        "version": 2,
        "lab": False,
        "master": model.make_master(
            ip="203.0.113.10",
            domain="master.example.com",
            name="🇷🇺 Master",
            login="admin",
            subscriptions=True,
        ),
        "nodes": [
            model.make_node(
                node_id="de",
                ip="198.51.100.11",
                domain="de.example.com",
                name="🇩🇪 Германия",
                login="admin",
                transport="tcp",
                hy2=False,
                cascade_domain="r-de.example.com",
            ),
            model.make_node(
                node_id="nl",
                ip="198.51.100.12",
                domain="nl.example.com",
                name="🇳🇱 Нидерланды",
                login="admin",
                transport="xhttp",
                hy2=True,
                cascade_domain="r-nl.example.com",
            ),
        ],
        "extra_ips": [],
        "bot": {"host": "nl", "subscription_base": ""},
        "artifacts": {
            "master_binary_url": model.DEFAULT_MASTER_BINARY_URL,
            "master_binary_sha256": "a" * 64,
            "master_binary_path": "",
        },
    }


def test_normalize_prod_plan_defaults():
    plan = model.normalize_plan(_sample_prod_plan(), lab=False)
    assert plan["master"]["ports"] == model.DEFAULT_MASTER_PORTS
    assert plan["nodes"][0]["ports"] == model.DEFAULT_NODE_PORTS
    assert plan["nodes"][0]["cascade_port"] == 14443
    assert plan["nodes"][1]["cascade_port"] == 14444
    assert model.cascade_local_port(plan, "de") == 14443
    assert model.cascade_local_port(plan, "nl") == 14444


def test_reject_same_host_port_collision():
    plan = _sample_prod_plan()
    plan["master"]["ports"]["caddy"] = 2053
    with pytest.raises(ValueError, match="порт"):
        model.normalize_plan(plan, lab=False)

    plan2 = _sample_prod_plan()
    plan2["nodes"][0]["ports"]["vless"] = 80
    with pytest.raises(ValueError, match="порт"):
        model.normalize_plan(plan2, lab=False)


def test_reject_bot_without_subscription_base():
    plan = _sample_prod_plan()
    plan["master"]["subscriptions"] = False
    plan["bot"] = {"host": "nl", "subscription_base": ""}
    with pytest.raises(ValueError, match="SUBSCRIPTION_BASE"):
        model.normalize_plan(plan, lab=False)

    plan["bot"]["subscription_base"] = "https://sub.example.com/sub/"
    normalized = model.normalize_plan(plan, lab=False)
    assert normalized["bot"]["subscription_base"] == "https://sub.example.com/sub/"

    for bad_url in ("https://", "https://user:pass@sub.example.com/a", "https://sub.example.com/a?x=1", "https://sub.example.com/a#frag"):
        plan["bot"]["subscription_base"] = bad_url
        with pytest.raises(ValueError, match="SUBSCRIPTION_BASE"):
            model.normalize_plan(plan, lab=False)


def test_lab_mode_allows_sally_test_and_private_ips():
    plan = _sample_prod_plan()
    plan["lab"] = True
    plan["master"]["ip"] = "192.168.128.10"
    plan["master"]["domain"] = "master.sally.test"
    plan["nodes"][0]["ip"] = "192.168.128.11"
    plan["nodes"][0]["domain"] = "germany.sally.test"
    plan["nodes"][0]["cascade_domain"] = "cascade-de.sally.test"
    plan["nodes"][1]["ip"] = "192.168.128.12"
    plan["nodes"][1]["domain"] = "netherlands.sally.test"
    plan["nodes"][1]["cascade_domain"] = "cascade-nl.sally.test"
    normalized = model.normalize_plan(plan, lab=True)
    assert normalized["lab"] is True

    bad = _sample_prod_plan()
    bad["nodes"][0]["ip"] = "127.0.0.1"
    with pytest.raises(ValueError):
        model.normalize_plan(bad, lab=False)


def test_add_and_remove_node_preserve_existing_cascade_ports():
    plan = model.normalize_plan(_sample_prod_plan(), lab=False)
    fi = model.make_node(
        node_id="fi",
        ip="198.51.100.13",
        domain="fi.example.com",
        name="🇫🇮 Финляндия",
        login="admin",
        transport="tcp",
        hy2=True,
        cascade_domain="r-fi.example.com",
    )
    updated = model.add_node_to_plan(plan, fi, lab=False)
    ports = {n["id"]: n["cascade_port"] for n in updated["nodes"]}
    assert ports == {"de": 14443, "nl": 14444, "fi": 14445}

    after_remove = model.remove_node_from_plan(updated, "de", lab=False)
    ports2 = {n["id"]: n["cascade_port"] for n in after_remove["nodes"]}
    assert ports2 == {"nl": 14444, "fi": 14445}
    assert after_remove["bot"]["host"] == "nl"

    after_bot_node_remove = model.remove_node_from_plan(after_remove, "nl", lab=False)
    assert after_bot_node_remove["bot"]["host"] is None


def test_state_db_roundtrip_and_clear(tmp_path):
    db = model.StateDB(tmp_path / "deploy.sqlite")
    assert db.load_plan() is None
    plan = model.normalize_plan(_sample_prod_plan(), lab=False)
    run_id = db.start_run(plan)
    db.record_step(run_id, "packages")
    assert db.load_plan() is None  # not marked ready yet
    db.save_plan(plan, step="ready")
    loaded = db.load_plan()
    assert loaded == plan
    db.clear()
    assert db.load_plan() is None

    # Secrets must never be stored inside a saved plan.
    bad = model.normalize_plan(_sample_prod_plan(), lab=False)
    bad["bot"]["bot_token"] = "123:secret"
    with pytest.raises(ValueError, match="секрет"):
        db.save_plan(bad)
