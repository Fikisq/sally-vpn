"""Unit tests for production Xray, Caddy, HAProxy, routing, and cert-sync templates."""

import base64
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import model
import templates


def _plan(lab=False):
    return model.normalize_plan(
        {
            "version": 2,
            "lab": lab,
            "master": model.make_master(
                ip="192.168.128.10" if lab else "203.0.113.10",
                domain="master.sally.test" if lab else "master.example.com",
                name="🇷🇺 Master",
                login="admin",
                subscriptions=True,
            ),
            "nodes": [
                model.make_node(
                    node_id="de",
                    ip="192.168.128.11" if lab else "198.51.100.11",
                    domain="germany.sally.test" if lab else "de.example.com",
                    name="🇩🇪 Германия",
                    login="admin",
                    transport="tcp",
                    hy2=False,
                    cascade_domain="cascade-de.sally.test" if lab else "r-de.example.com",
                ),
                model.make_node(
                    node_id="nl",
                    ip="192.168.128.12" if lab else "198.51.100.12",
                    domain="netherlands.sally.test" if lab else "nl.example.com",
                    name="🇳🇱 Нидерланды",
                    login="admin",
                    transport="xhttp",
                    hy2=True,
                    cascade_domain="cascade-nl.sally.test" if lab else "r-nl.example.com",
                ),
            ],
            "extra_ips": [],
            "bot": {"host": None, "subscription_base": ""},
            "artifacts": {},
        },
        lab=lab,
    )


def test_vless_tcp_and_xhttp_match_prod_params():
    plan = _plan(lab=False)
    tcp = templates.build_vless_tcp_inbound(
        plan["nodes"][0],
        private_key="priv-tcp",
        public_key="pub-tcp",
        short_ids=["abcd1234"],
    )
    assert tcp["protocol"] == "vless"
    assert tcp["port"] == 443
    assert tcp["streamSettings"]["network"] == "tcp"
    assert tcp["streamSettings"]["tcpSettings"] == {
        "acceptProxyProtocol": False,
        "header": {"type": "none"},
    }
    rs_tcp = tcp["streamSettings"]["realitySettings"]
    assert rs_tcp["target"] == "127.0.0.1:8443"
    assert rs_tcp["serverNames"] == ["de.example.com"]
    assert rs_tcp["maxTimediff"] == 0
    assert rs_tcp["settings"]["fingerprint"] == "firefox"
    assert tcp["sniffing"] == {"enabled": True, "destOverride": ["http", "tls", "quic"]}

    xhttp = templates.build_vless_xhttp_inbound(
        plan["nodes"][1],
        private_key="priv-xhttp",
        public_key="pub-xhttp",
        short_ids=["beef5678"],
        xhttp_path="/api/v2/deadbeef1234",
    )
    xs = xhttp["streamSettings"]["xhttpSettings"]
    assert xs == {
        "path": "/api/v2/deadbeef1234",
        "host": "nl.example.com",
        "mode": "stream-up",
        "xPaddingBytes": "200-1200",
        "scStreamUpServerSecs": "20-80",
        "uplinkHTTPMethod": "POST",
        "h2Params": {"MaxReadFrameSize": 16384},
    }
    rs_x = xhttp["streamSettings"]["realitySettings"]
    assert rs_x["target"] == "127.0.0.1:8443"
    assert rs_x["maxTimediff"] == 120000
    assert rs_x["settings"]["serverName"] == "nl.example.com"
    assert rs_x["settings"]["fingerprint"] == "firefox"


def test_hy2_matches_prod_quic_and_cert_paths():
    plan = _plan(lab=False)
    hy = templates.build_hy2_inbound(plan["nodes"][1])
    assert hy["protocol"] == "hysteria"
    assert hy["port"] == 443
    hs = hy["streamSettings"]["hysteriaSettings"]
    assert hs["version"] == 2
    assert hs["udpIdleTimeout"] == 360
    assert hs["masquerade"]["type"] == "file"
    assert hs["masquerade"]["dir"] == "/var/www/sally/nl.example.com"
    tls = hy["streamSettings"]["tlsSettings"]
    assert tls["serverName"] == "nl.example.com"
    assert tls["alpn"] == ["h3"]
    assert tls["rejectUnknownSni"] is True
    cert = tls["certificates"][0]
    assert cert["certificateFile"] == "/etc/sally-certs/nl.example.com/fullchain.pem"
    assert cert["keyFile"] == "/etc/sally-certs/nl.example.com/privkey.pem"
    qp = hy["streamSettings"]["finalmask"]["quicParams"]
    assert qp["congestion"] == "bbr"
    assert qp["bbrProfile"] == "aggressive"
    assert qp["initStreamReceiveWindow"] == 8388608
    assert qp["initConnectionReceiveWindow"] == 20971520


def test_merge_node_xray_dns_idempotent():
    base = {
        "routing": {
            "domainStrategy": "AsIs",
            "rules": [
                {"type": "field", "inboundTag": ["api"], "outboundTag": "api"},
                {"type": "field", "comment": "custom", "domain": ["domain:example.org"], "outboundTag": "direct"},
            ],
        },
        "outbounds": [
            {"tag": "direct", "protocol": "freedom"},
            {"tag": "blocked", "protocol": "blackhole"},
        ],
    }
    once = templates.merge_node_xray_dns(base)
    twice = templates.merge_node_xray_dns(once)
    assert once == twice
    assert any(o.get("tag") == "dns_out" and o.get("protocol") == "dns" for o in twice["outbounds"])
    dns_rules = [r for r in twice["routing"]["rules"] if r.get("outboundTag") == "dns_out"]
    assert len(dns_rules) == 1
    assert dns_rules[0]["port"] == "53"
    assert dns_rules[0]["network"] == "tcp,udp"
    assert any(r.get("comment") == "custom" for r in twice["routing"]["rules"])
    servers = twice["dns"]["servers"]
    assert any("1.1.1.1" in (s["address"] if isinstance(s, dict) else s) for s in servers)
    assert any("8.8.8.8" in (s["address"] if isinstance(s, dict) else s) for s in servers)


def test_master_caddyfile_prod_vs_lab():
    prod = _plan(lab=False)
    prod_caddy = templates.render_master_caddyfile(
        prod,
        sub_path="/sub/",
        sub_json_path="/sub-json/",
        web_base_path="/main/",
    )
    assert "tls internal" not in prod_caddy
    assert "https://master.example.com:9443" in prod_caddy
    assert "reverse_proxy http://127.0.0.1:2096" in prod_caddy
    assert "https://127.0.0.1:2096" not in prod_caddy
    assert "https://master.example.com:2053" in prod_caddy
    assert "/main/sponsors*" in prod_caddy
    assert "reverse_proxy 127.0.0.1:20530" in prod_caddy
    assert "https://r-de.example.com:9443" in prod_caddy

    lab = _plan(lab=True)
    lab_caddy = templates.render_master_caddyfile(
        lab,
        sub_path="/sub/",
        sub_json_path="/sub-json/",
        web_base_path="/main/",
    )
    assert "tls internal" in lab_caddy
    assert "https://master.sally.test:9443" in lab_caddy


def test_master_haproxy_sni_and_send_proxy_v2():
    plan = _plan(lab=False)
    cfg = templates.render_master_haproxy(plan)
    assert "bind :443" in cfg
    assert "req.ssl_sni -i master.example.com" in cfg
    assert "server local 127.0.0.1:9443" in cfg
    assert "req.ssl_sni -i r-de.example.com" in cfg
    assert "server local 127.0.0.1:14443 send-proxy-v2" in cfg
    assert "req.ssl_sni -i r-nl.example.com" in cfg
    assert "server local 127.0.0.1:14444 send-proxy-v2" in cfg


def test_happ_routing_uri_embeds_master_domain():
    profile_path = Path(__file__).resolve().parents[1] / "assets" / "profile.json"
    profile = json.loads(profile_path.read_text(encoding="utf-8"))
    uri = templates.build_happ_routing_uri(profile, "master.example.com")
    assert uri.startswith("happ://routing/onadd/")
    raw_b64 = uri.removeprefix("happ://routing/onadd/")
    decoded = json.loads(base64.b64decode(raw_b64).decode("utf-8"))
    assert "domain:master.example.com" in decoded["ProxySites"]
    assert "domain:master.sally.test" not in decoded["ProxySites"]
    assert decoded["Name"] == "Россия — базовый"
    assert decoded["RouteOrder"] == "block-proxy-direct"


def test_cert_sync_units_include_daily_timer():
    units = templates.render_cert_sync_units("fi.example.com", lab=False)
    assert "timer" in units
    assert "OnCalendar=daily" in units["timer"]
    assert "sally-cert-sync.service" in units["path"]
