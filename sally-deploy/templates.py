"""Production Xray, Caddy, HAProxy, routing, and cert-sync templates for Sally Deploy."""

import base64
import copy
import html
import json
import re

INTERNAL_PANEL_PORT = 20530
DEFAULT_SUB_UA_REGEX = r"(?i)^(happ|incy|v2raytun)([ /]|$)"


_WEB_BASE_PATH_RE = re.compile(r"^/(?:[A-Za-z0-9_-]+/)*$")


def normalize_web_base_path(raw: str, *, allow_empty: bool = False) -> str:
    text = str(raw or "").strip()
    if not text:
        if allow_empty:
            return ""
        return "/"
    trimmed = text.strip("/")
    normalized = f"/{trimmed}/" if trimmed else "/"
    if not _WEB_BASE_PATH_RE.fullmatch(normalized):
        raise ValueError(f"Некорректный webBasePath: {raw!r}")
    return normalized


def public_url(domain: str, port: int, path: str = "/") -> str:
    norm_path = path if path.startswith("/") else "/" + path
    port_part = "" if int(port) == 443 else f":{int(port)}"
    return f"https://{domain}{port_part}{norm_path}"


def build_vless_tcp_inbound(
    node: dict,
    *,
    private_key: str,
    public_key: str,
    short_ids: list[str],
) -> dict:
    domain = node["domain"]
    caddy_port = node["ports"]["caddy"]
    return {
        "enable": True,
        "remark": node["name"],
        "port": node["ports"]["vless"],
        "listen": "",
        "protocol": "vless",
        "settings": {"clients": [], "decryption": "none"},
        "streamSettings": {
            "network": "tcp",
            "tcpSettings": {
                "acceptProxyProtocol": False,
                "header": {"type": "none"},
            },
            "security": "reality",
            "realitySettings": {
                "show": False,
                "xver": 0,
                "target": f"127.0.0.1:{caddy_port}",
                "serverNames": [domain],
                "privateKey": private_key,
                "minClientVer": "",
                "maxClientVer": "",
                "maxTimediff": 0,
                "shortIds": list(short_ids),
                "mldsa65Seed": "",
                "settings": {
                    "publicKey": public_key,
                    "fingerprint": "firefox",
                    "serverName": "",
                    "spiderX": "/",
                    "mldsa65Verify": "",
                },
            },
        },
        "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"]},
    }


def build_vless_xhttp_inbound(
    node: dict,
    *,
    private_key: str,
    public_key: str,
    short_ids: list[str],
    xhttp_path: str,
) -> dict:
    domain = node["domain"]
    caddy_port = node["ports"]["caddy"]
    return {
        "enable": True,
        "remark": node["name"],
        "port": node["ports"]["vless"],
        "listen": "",
        "protocol": "vless",
        "settings": {"clients": [], "decryption": "none"},
        "streamSettings": {
            "network": "xhttp",
            "xhttpSettings": {
                "path": xhttp_path,
                "host": domain,
                "mode": "stream-up",
                "xPaddingBytes": "200-1200",
                "scStreamUpServerSecs": "20-80",
                "uplinkHTTPMethod": "POST",
                "h2Params": {"MaxReadFrameSize": 16384},
            },
            "security": "reality",
            "realitySettings": {
                "show": False,
                "xver": 0,
                "target": f"127.0.0.1:{caddy_port}",
                "serverNames": [domain],
                "privateKey": private_key,
                "minClientVer": "",
                "maxClientVer": "",
                "maxTimediff": 120000,
                "shortIds": list(short_ids),
                "mldsa65Seed": "",
                "settings": {
                    "publicKey": public_key,
                    "fingerprint": "firefox",
                    "serverName": domain,
                    "spiderX": "/",
                    "mldsa65Verify": "",
                },
            },
        },
        "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"]},
    }


def build_hy2_inbound(node: dict) -> dict:
    domain = node["domain"]
    return {
        "enable": True,
        "remark": node["name"] + " Игры",
        "port": node["ports"]["hy2"],
        "listen": "",
        "protocol": "hysteria",
        "settings": {"clients": [], "version": 2},
        "streamSettings": {
            "network": "hysteria",
            "hysteriaSettings": {
                "version": 2,
                "udpIdleTimeout": 360,
                "masquerade": {
                    "type": "file",
                    "dir": f"/var/www/sally/{domain}",
                    "url": "",
                    "rewriteHost": False,
                    "insecure": False,
                    "content": "",
                    "headers": {},
                    "statusCode": 0,
                },
            },
            "security": "tls",
            "tlsSettings": {
                "serverName": domain,
                "minVersion": "1.2",
                "maxVersion": "1.3",
                "cipherSuites": "",
                "rejectUnknownSni": True,
                "disableSystemRoot": False,
                "enableSessionResumption": True,
                "certificates": [
                    {
                        "ocspStapling": 3600,
                        "oneTimeLoading": False,
                        "usage": "encipherment",
                        "buildChain": False,
                        "certificateFile": f"/etc/sally-certs/{domain}/fullchain.pem",
                        "keyFile": f"/etc/sally-certs/{domain}/privkey.pem",
                    }
                ],
                "alpn": ["h3"],
                "echServerKeys": "",
                "settings": {
                    "fingerprint": "firefox",
                    "echConfigList": "",
                    "pinnedPeerCertSha256": [],
                    "verifyPeerCertByName": "",
                },
            },
            "externalProxy": [],
            "finalmask": {
                "quicParams": {
                    "congestion": "bbr",
                    "bbrProfile": "aggressive",
                    "debug": False,
                    "initStreamReceiveWindow": 8388608,
                    "maxStreamReceiveWindow": 8388608,
                    "initConnectionReceiveWindow": 20971520,
                    "maxConnectionReceiveWindow": 20971520,
                    "maxIdleTimeout": 30,
                    "keepAlivePeriod": 10,
                    "disablePathMTUDiscovery": False,
                    "maxIncomingStreams": 1024,
                }
            },
        },
        "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"]},
    }


def build_cascade_inbound(
    master: dict,
    node: dict,
    *,
    private_key: str,
    public_key: str,
    short_ids: list[str],
    remark: str,
) -> dict:
    caddy_port = master["ports"]["caddy"]
    cascade_domain = node["cascade_domain"]
    return {
        "enable": True,
        "remark": remark,
        "port": node["cascade_port"],
        "listen": "127.0.0.1",
        "protocol": "vless",
        "settings": {"clients": [], "decryption": "none"},
        "streamSettings": {
            "network": "tcp",
            "tcpSettings": {
                "acceptProxyProtocol": True,
                "header": {"type": "none"},
            },
            "security": "reality",
            "realitySettings": {
                "show": False,
                "xver": 0,
                "target": f"127.0.0.1:{caddy_port}",
                "serverNames": [cascade_domain],
                "privateKey": private_key,
                "minClientVer": "",
                "maxClientVer": "",
                "maxTimediff": 0,
                "shortIds": list(short_ids),
                "mldsa65Seed": "",
                "settings": {
                    "publicKey": public_key,
                    "fingerprint": "firefox",
                    "serverName": "",
                    "spiderX": "/",
                    "mldsa65Verify": "",
                },
            },
        },
        "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"]},
    }


def build_cascade_outbound(
    node: dict,
    *,
    client_uuid: str,
    public_key: str,
    short_id: str,
    xhttp_path: str = "",
) -> dict:
    stream = {
        "network": node["transport"],
        "security": "reality",
        "realitySettings": {
            "fingerprint": "firefox",
            "serverName": node["domain"],
            "publicKey": public_key,
            "shortId": short_id,
            "spiderX": "/",
        },
    }
    if node["transport"] == "xhttp":
        stream["xhttpSettings"] = {
            "path": xhttp_path,
            "host": node["domain"],
            "mode": "stream-up",
            "xPaddingBytes": "200-1200",
            "scStreamUpServerSecs": "20-80",
            "uplinkHTTPMethod": "POST",
        }
    return {
        "tag": f"cascade-{node['id']}",
        "protocol": "vless",
        "settings": {
            "address": node["ip"],
            "port": node["ports"]["vless"],
            "id": client_uuid,
            "encryption": "none",
            "flow": "xtls-rprx-vision" if node["transport"] == "tcp" else "",
        },
        "streamSettings": stream,
    }


def merge_node_xray_dns(template_cfg: dict) -> dict:
    """Ensure DoH/DoT DNS, dns_out outbound, and port-53 interception rule exist."""
    cfg = copy.deepcopy(template_cfg) if isinstance(template_cfg, dict) else {}
    cfg["dns"] = {
        "tag": "dns_inbound",
        "hosts": {
            "cloudflare-dns.com": ["1.1.1.1", "1.0.0.1"],
            "dns.google": ["8.8.8.8", "8.8.4.4"],
        },
        "servers": [
            {
                "address": "https://1.1.1.1/dns-query",
                "queryStrategy": "UseIPv4",
                "timeoutMs": 4000,
                "disableCache": False,
            },
            {
                "address": "https://8.8.8.8/dns-query",
                "queryStrategy": "UseIPv4",
                "timeoutMs": 4000,
                "disableCache": False,
            },
        ],
        "queryStrategy": "UseIPv4",
        "disableCache": False,
        "disableFallback": True,
        "enableParallelQuery": True,
        "useSystemHosts": True,
    }

    outbounds = list(cfg.get("outbounds") or [])
    if not any(isinstance(o, dict) and o.get("tag") == "direct" for o in outbounds):
        outbounds.append({"tag": "direct", "protocol": "freedom"})
    if not any(isinstance(o, dict) and o.get("tag") == "blocked" for o in outbounds):
        outbounds.append({"tag": "blocked", "protocol": "blackhole"})
    if not any(isinstance(o, dict) and o.get("tag") == "dns_out" for o in outbounds):
        outbounds.append({"tag": "dns_out", "protocol": "dns"})
    cfg["outbounds"] = outbounds

    routing = dict(cfg.get("routing") or {})
    routing.setdefault("domainStrategy", "AsIs")
    rules = list(routing.get("rules") or [])

    dns_rule = {
        "type": "field",
        "enabled": True,
        "port": "53",
        "network": "tcp,udp",
        "outboundTag": "dns_out",
    }
    if not any(
        isinstance(r, dict) and r.get("outboundTag") == "dns_out" and str(r.get("port")) == "53"
        for r in rules
    ):
        insert_at = 1 if rules and rules[0].get("outboundTag") == "api" else 0
        rules.insert(insert_at, dns_rule)
    if not any(isinstance(r, dict) and r.get("ip") == ["geoip:private"] for r in rules):
        rules.append({"type": "field", "enabled": True, "ip": ["geoip:private"], "outboundTag": "blocked"})
    if not any(isinstance(r, dict) and r.get("protocol") == ["bittorrent"] for r in rules):
        rules.append({"type": "field", "enabled": True, "protocol": ["bittorrent"], "outboundTag": "blocked"})

    routing["rules"] = rules
    cfg["routing"] = routing
    return cfg


def merge_master_xray_cascades(
    template_cfg: dict,
    cascades: list[dict],
    *,
    replace_all: bool = True,
) -> dict:
    """Replace Sally-managed cascade-* outbounds/rules, or upsert only given tags."""
    cfg = copy.deepcopy(template_cfg) if isinstance(template_cfg, dict) else {}
    target_tags = {item["outbound"]["tag"] for item in cascades}

    def _should_drop(tag: str) -> bool:
        if replace_all:
            return tag.startswith("cascade-")
        return tag in target_tags

    outbounds = [
        o
        for o in (cfg.get("outbounds") or [])
        if not (isinstance(o, dict) and _should_drop(str(o.get("tag", ""))))
    ]
    for item in cascades:
        outbounds.append(item["outbound"])
    cfg["outbounds"] = outbounds

    routing = dict(cfg.get("routing") or {})
    routing.setdefault("domainStrategy", "AsIs")
    rules = [
        r
        for r in (routing.get("rules") or [])
        if not (isinstance(r, dict) and _should_drop(str(r.get("outboundTag", ""))))
    ]
    for item in cascades:
        rules.append(
            {
                "type": "field",
                "enabled": True,
                "comment": f"Sally cascade {item['node_id']}",
                "inboundTag": [item["inbound_tag"]],
                "outboundTag": item["outbound"]["tag"],
            }
        )
    routing["rules"] = rules
    cfg["routing"] = routing
    return cfg


def build_happ_routing_uri(profile: dict, master_domain: str) -> str:
    data = copy.deepcopy(profile)
    proxy_sites = [
        f"domain:{master_domain}" if x == "domain:master.sally.test" else x
        for x in data.get("ProxySites", [])
    ]
    if f"domain:{master_domain}" not in proxy_sites:
        proxy_sites.append(f"domain:{master_domain}")
    data["ProxySites"] = proxy_sites
    encoded = base64.b64encode(
        json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    ).decode("ascii")
    return "happ://routing/onadd/" + encoded


def render_decoy_html(domain: str, theme: str = "minimal") -> str:
    safe_domain = html.escape(domain)
    title, subtitle, bg, accent = {
        "minimal": (safe_domain, "Service endpoint", "#111827", "#38bdf8"),
        "sally": ("Sally", "Network infrastructure portal", "#1e1b4b", "#a78bfa"),
        "status": (safe_domain, "All systems operational", "#0f172a", "#34d399"),
    }.get(theme, (safe_domain, "Service endpoint", "#111827", "#38bdf8"))
    return (
        f'<!doctype html><html lang="en"><meta charset="utf-8">'
        f'<meta name="viewport" content="width=device-width,initial-scale=1">'
        f"<title>{title}</title>"
        f"<style>body{{background:{bg};color:#f8fafc;font:18px/1.6 system-ui,sans-serif;margin:12vw}}"
        f"small{{color:{accent};letter-spacing:.12em;text-transform:uppercase}}"
        f"h1{{font-size:clamp(24px,5vw,60px);margin:.4em 0}}</style>"
        f"<small>{safe_domain}</small><h1>{title}</h1><p>{subtitle}</p></html>\n"
    )


def _caddy_global_block(https_port: int, *, lab: bool) -> str:
    skip = "    skip_install_trust\n" if lab else ""
    return (
        "{\n"
        f"    https_port {https_port}\n"
        "    auto_https disable_redirects\n"
        f"{skip}"
        f"    servers :{https_port} {{\n"
        "        protocols h1 h2\n"
        "        timeouts {\n"
        "            read_body   10s\n"
        "            read_header 5s\n"
        "            write       10s\n"
        "            idle        30s\n"
        "        }\n"
        "    }\n"
        "}\n\n"
    )


def render_master_caddyfile(
    plan: dict,
    *,
    sub_path: str,
    sub_json_path: str,
    web_base_path: str,
) -> str:
    master = plan["master"]
    lab = bool(plan.get("lab"))
    domain = master["domain"]
    caddy_port = master["ports"]["caddy"]
    panel_port = master["ports"]["panel"]
    sub_port = master["ports"]["sub"]
    tls_line = "    tls internal\n" if lab else ""
    base = "/" + web_base_path.strip("/") + "/" if web_base_path.strip("/") else "/"

    parts = [_caddy_global_block(caddy_port, lab=lab)]

    # Public master decoy + subscription reverse proxy (behind HAProxy on :443)
    sub_block = ""
    if master["subscriptions"]:
        sub_block = (
            f"    @sub path {sub_path}* {sub_json_path}*\n"
            "    handle @sub {\n"
            "        header Access-Control-Allow-Origin *\n"
            f"        reverse_proxy http://127.0.0.1:{sub_port} {{\n"
            f"            header_up Host {domain}\n"
            "        }\n"
            "    }\n"
        )
    parts.append(
        f"https://{domain}:{caddy_port} {{\n"
        "    bind 127.0.0.1\n"
        f"{tls_line}"
        "    header -Server\n"
        '    header X-Robots-Tag "noindex, nofollow"\n'
        f"{sub_block}"
        "    handle {\n"
        f"        root * /var/www/sally/{domain}\n"
        "        file_server\n"
        "    }\n"
        "}\n\n"
    )

    # Panel reverse proxy (UFW-restricted to cluster + trusted IPs)
    parts.append(
        f"https://{domain}:{panel_port} {{\n"
        f"{tls_line}"
        "    header -Server\n"
        f"    @sponsors path {base}sponsors*\n"
        "    handle @sponsors {\n"
        '        header Content-Type "application/json"\n'
        '        respond `{"success":true,"msg":"","obj":{"contact":"","sponsors":[]}}` 200\n'
        "    }\n"
        "    handle {\n"
        f"        reverse_proxy 127.0.0.1:{INTERNAL_PANEL_PORT}\n"
        "    }\n"
        "}\n\n"
    )

    # Cascade decoy domains on master (for REALITY self-steal + ACME HTTP-01)
    for node in plan["nodes"]:
        cdom = node.get("cascade_domain")
        if not cdom:
            continue
        parts.append(
            f"https://{cdom}:{caddy_port} {{\n"
            "    bind 127.0.0.1\n"
            f"{tls_line}"
            "    header -Server\n"
            "    handle {\n"
            f"        root * /var/www/sally/{cdom}\n"
            "        file_server\n"
            "    }\n"
            "}\n\n"
        )
        if not lab:
            parts.append(f"http://{cdom} {{\n    redir https://{{host}}{{uri}} 308\n}}\n\n")

    if lab:
        parts.append(":80 {\n    redir https://{host}{uri} 308\n}\n")
    else:
        parts.append(f"http://{domain} {{\n    redir https://{{host}}{{uri}} 308\n}}\n")
    return "".join(parts)


def render_node_caddyfile(node: dict, *, lab: bool) -> str:
    domain = node["domain"]
    caddy_port = node["ports"]["caddy"]
    panel_port = node["ports"]["panel"]
    tls_line = "    tls internal\n" if lab else ""
    parts = [_caddy_global_block(caddy_port, lab=lab)]
    parts.append(
        f"https://{domain}:{caddy_port} {{\n"
        "    bind 127.0.0.1\n"
        f"{tls_line}"
        "    header -Server\n"
        "    handle {\n"
        f"        root * /var/www/sally/{domain}\n"
        "        file_server\n"
        "    }\n"
        "}\n\n"
    )
    parts.append(
        f"https://{domain}:{panel_port} {{\n"
        f"{tls_line}"
        "    header -Server\n"
        f"    reverse_proxy 127.0.0.1:{INTERNAL_PANEL_PORT}\n"
        "}\n\n"
    )
    if lab:
        parts.append(":80 {\n    redir https://{host}{uri} 308\n}\n")
    else:
        parts.append(f"http://{domain} {{\n    redir https://{{host}}{{uri}} 308\n}}\n")
    return "".join(parts)


def render_master_haproxy(plan: dict) -> str:
    master = plan["master"]
    entry_port = master["ports"]["entry"]
    caddy_port = master["ports"]["caddy"]
    domain = master["domain"]

    acl_lines = [f"    use_backend caddy_master if {{ req.ssl_sni -i {domain} }}"]
    backends = [
        (
            "backend caddy_master\n"
            "    mode tcp\n"
            "    timeout connect 5s\n"
            "    timeout server 2m\n"
            f"    server local 127.0.0.1:{caddy_port}\n"
        )
    ]
    for node in plan["nodes"]:
        cdom = node.get("cascade_domain")
        cport = node.get("cascade_port")
        if not cdom or not cport:
            continue
        bname = f"cascade_{node['id']}"
        acl_lines.append(f"    use_backend {bname} if {{ req.ssl_sni -i {cdom} }}")
        backends.append(
            f"\nbackend {bname}\n"
            "    mode tcp\n"
            "    timeout connect 5s\n"
            "    timeout server 2m\n"
            f"    server local 127.0.0.1:{cport} send-proxy-v2\n"
        )

    return (
        "global\n"
        "    log /dev/log local0\n"
        "    chroot /var/lib/haproxy\n"
        "    user haproxy\n"
        "    group haproxy\n"
        "    daemon\n\n"
        "defaults\n"
        "    log global\n"
        "    mode tcp\n"
        "    option tcplog\n"
        "    option dontlognull\n"
        "    timeout connect 5s\n"
        "    timeout client 2m\n"
        "    timeout server 2m\n\n"
        "frontend sally_shared_tls\n"
        f"    bind :{entry_port}\n"
        "    mode tcp\n"
        "    tcp-request inspect-delay 5s\n"
        "    tcp-request content accept if { req.ssl_hello_type 1 }\n"
        + "\n".join(acl_lines)
        + "\n    default_backend caddy_master\n\n"
        + "".join(backends)
    )


def render_cert_sync_units(domain: str, *, lab: bool) -> dict[str, str]:
    """Generate script + systemd path/service units to copy Caddy certs for Hysteria 2."""
    issuer_glob = "local" if lab else "acme*"
    script = f"""#!/usr/bin/env python3
import os, pathlib, subprocess, tempfile

DOMAIN = {domain!r}
ROOT = pathlib.Path("/var/lib/caddy/.local/share/caddy/certificates")
DEST = pathlib.Path("/etc/sally-certs") / DOMAIN
DEST.mkdir(parents=True, exist_ok=True)
os.chmod(DEST, 0o700)

candidates = sorted(ROOT.glob("{issuer_glob}/" + DOMAIN + "/" + DOMAIN + ".crt"))
if not candidates:
    raise SystemExit("Caddy certificate not found for " + DOMAIN)
crt_src = candidates[-1]
key_src = crt_src.with_suffix(".key")

changed = False
for src, name in ((crt_src, "fullchain.pem"), (key_src, "privkey.pem")):
    data = src.read_bytes()
    target = DEST / name
    if target.exists() and target.read_bytes() == data:
        os.chmod(target, 0o600)
        continue
    with tempfile.NamedTemporaryFile(dir=DEST, delete=False) as tmp:
        tmp.write(data)
        os.fchmod(tmp.fileno(), 0o600)
    os.replace(tmp.name, target)
    changed = True

if changed:
    subprocess.run(["systemctl", "try-restart", "x-ui"], check=False)
"""
    service = (
        "[Unit]\n"
        f"Description=Sync Caddy TLS certificate for {domain} (Sally HY2)\n"
        "After=caddy.service\n\n"
        "[Service]\n"
        "Type=oneshot\n"
        "ExecStart=/usr/bin/python3 -I -B /usr/local/sbin/sally-cert-sync.py\n"
    )
    path_unit = (
        "[Unit]\n"
        f"Description=Watch Caddy certificates for {domain}\n\n"
        "[Path]\n"
        "PathChanged=/var/lib/caddy/.local/share/caddy/certificates\n"
        "Unit=sally-cert-sync.service\n\n"
        "[Install]\n"
        "WantedBy=multi-user.target\n"
    )
    timer_unit = (
        "[Unit]\n"
        f"Description=Daily Caddy TLS certificate sync for {domain} (Sally HY2)\n\n"
        "[Timer]\n"
        "OnCalendar=daily\n"
        "RandomizedDelaySec=15m\n"
        "Persistent=true\n\n"
        "[Install]\n"
        "WantedBy=timers.target\n"
    )
    return {
        "script": script,
        "service": service,
        "path": path_unit,
        "timer": timer_unit,
    }
