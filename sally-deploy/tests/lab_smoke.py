"""End-to-end verification script run on sally-master after --lab install."""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import guest

import deploy


def smoke() -> None:
    plan = deploy.STATE_DB.load_plan()
    if not plan:
        raise RuntimeError("План не найден в StateDB")

    nodes = guest.api("nodes/list") or []
    online = {n["name"]: n for n in nodes if n.get("status") == "online"}
    expected_nodes = {n["id"] for n in plan["nodes"]}
    if set(online) != expected_nodes:
        raise RuntimeError(f"Онлайн ноды {set(online)} != ожидаемые {expected_nodes}")

    inbounds = guest.api("inbounds/list") or []
    hosts = guest.api("hosts/raw") or []
    sally_data = guest.api("sub-balancers/sally/data") or {}
    profiles = sally_data.get("profiles") or []
    failover = next((p for p in profiles if p.get("remark") == "Автовыбор"), None)
    if not failover or failover.get("strategy") != "failover" or not failover.get("enabled"):
        raise RuntimeError(f"Профиль Автовыбор (Failover) не настроен: {profiles}")

    settings = guest.api("setting/all", {}) or {}
    if not settings.get("subEnable") or not settings.get("subJsonEnable"):
        raise RuntimeError("Подписки на мастере не включены")
    if not str(settings.get("subJsonRoutingRules") or "").startswith("happ://routing/onadd/"):
        raise RuntimeError("Профиль маршрутизации subJsonRoutingRules не задан")

    runtime = json.loads((guest.PANEL / "bin/config.json").read_text())
    for node in plan["nodes"]:
        if node.get("cascade_domain"):
            tag = "cascade-" + node["id"]
            outbound = next((o for o in runtime["outbounds"] if o.get("tag") == tag), None)
            if not outbound or outbound["streamSettings"]["network"] != node["transport"]:
                raise RuntimeError(f"В конфигурации Xray отсутствует ожидаемый {tag}")
            if not any(r.get("outboundTag") == tag for r in runtime["routing"]["rules"]):
                raise RuntimeError(f"Нет правила для {tag}")

    # Verify dns_out on every foreign node
    for n in plan["nodes"]:
        if not deploy.call(n, "dns_ready", lab=True):
            raise RuntimeError(f"Не настроен dns_out на {n['id']}")
        info = deploy.call(n, "inspect", lab=True, has_bot=(plan["bot"]["host"] == n["id"]))
        for svc, st in info["services"].items():
            if st != "active":
                raise RuntimeError(f"На ноде {n['id']} служба {svc} в состоянии {st}")

    print(
        json.dumps(
            {
                "nodes_online": sorted(online),
                "inbounds_count": len(inbounds),
                "hosts_count": len(hosts),
                "failover_primary": failover["primary"],
                "failover_reserve": failover["reserve"],
            },
            ensure_ascii=False,
        )
    )


if __name__ == "__main__":
    smoke()
