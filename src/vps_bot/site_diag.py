"""Shared site-diagnostic utilities, ephemeral Xray config builder, and DeepSeek client.

Read-only by design: never writes to 3x-ui or touches production Xray configs.
"""

from __future__ import annotations

import copy
import ipaddress
import json
import logging
import re
import socket
from urllib.parse import urlsplit

import httpx

log = logging.getLogger(__name__)

USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/131.0.0.0 Safari/537.36"
)

_HOST_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
)
_URL_IN_TEXT_RE = re.compile(
    r"([a-zA-Z][a-zA-Z0-9+.-]*://[^\s<>\"']+|(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,24}(?:/[^\s<>\"']*)?)"
)

_NOISE_DOMAINS = frozenset(
    {
        "google-analytics.com",
        "googletagmanager.com",
        "googlesyndication.com",
        "doubleclick.net",
        "googleadservices.com",
        "mc.yandex.ru",
        "mc.yandex.com",
        "yandex.ru",
        "yandex.net",
        "top-fwz1.mail.ru",
        "vk.com",
        "vk.ru",
        "facebook.net",
        "connect.facebook.net",
        "hotjar.com",
        "sentry.io",
        "fonts.googleapis.com",
        "fonts.gstatic.com",
        "w3.org",
        "schema.org",
        "opengraph.org",
        "ogp.me",
        "adriver.ru",
        "betweendigital.com",
        "sape.ru",
        "adplay.ru",
        "ohmy.bid",
        "otm-r.com",
        "webvisor.com",
        "smi2.ru",
        "acint.net",
        "apptracer.ru",
        "kimberlite.io",
        "google.com",
        "google.ru",
        "google.by",
        "google.kz",
        "cloudflare.com",
        "challenges.cloudflare.com",
        "github.com",
        "githubusercontent.com",
        "telegram.org",
        "t.me",
        "yastatic.net",
        "polyfill-fastly.io",
        "jsdelivr.net",
        "unpkg.com",
        "cdnjs.cloudflare.com",
    }
)

_FORBIDDEN_ROUTE_ROOTS = frozenset(
    {
        "google.com",
        "googleapis.com",
        "gstatic.com",
        "cloudflare.com",
        "cloudfront.net",
        "yandex.ru",
        "yandex.net",
        "yastatic.net",
        "polyfill-fastly.io",
        "jsdelivr.net",
        "unpkg.com",
        "mail.ru",
        "vk.com",
        "github.com",
        "apple.com",
        "microsoft.com",
        "amazonaws.com",
        "akamaized.net",
        "fastly.net",
    }
)

_BLOCK_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "cloudflare_challenge",
        re.compile(
            r"just a moment|cf-browser-verification|challenges\.cloudflare\.com|__cf_chl",
            re.IGNORECASE,
        ),
    ),
    (
        "ddos_guard_geoblock",
        re.compile(r"ddos-guard/geoblocked|код ошибки 1020|error 1020", re.IGNORECASE),
    ),
    ("ddos_guard", re.compile(r"ddos-guard|check\.ddos-guard", re.IGNORECASE)),
    (
        "qrator_or_waf",
        re.compile(r"qrator|variti|stormwall|sucuri|incapsula|imperva", re.IGNORECASE),
    ),
    (
        "geo_block",
        re.compile(
            r"not available in your (country|region)|недоступ\w+ в вашем регионе|"
            r"доступ ограничен|unavailable for legal reasons|geoblock|geo-blocked|"
            r"restricted in your country",
            re.IGNORECASE,
        ),
    ),
    (
        "access_denied",
        re.compile(
            r"access denied|you have been blocked|sorry, you have been blocked|403 forbidden",
            re.IGNORECASE,
        ),
    ),
    (
        "captcha",
        re.compile(
            r"captcha|recaptcha|hcaptcha|turnstile|подтвердите, что вы не робот",
            re.IGNORECASE,
        ),
    ),
)

_ALLOWED_OUTBOUND_EXACT = frozenset({"direct", "warp-masque"})
_ALLOWED_OUTBOUND_PREFIXES = ("relay", "sub2-", "bybit")


class InvalidTargetError(ValueError):
    """Raised when the target URL or resolved IP is unsafe or invalid."""


def is_noise_domain(host: str) -> bool:
    h = host.lower().strip(".")
    return any(h == d or h.endswith("." + d) for d in _NOISE_DOMAINS)


def base_domain(host: str) -> str:
    parts = host.lower().strip(".").split(".")
    if len(parts) <= 2:
        return ".".join(parts)
    if parts[-1] in ("uk", "au", "jp", "br") and parts[-2] in ("co", "com", "org", "net"):
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def extract_url_and_note(raw: str) -> tuple[str, str]:
    """Extract first public HTTP/HTTPS URL or bare domain from text, returning (url, note)."""
    text = (raw or "").strip()
    if not text:
        raise InvalidTargetError("Пустой запрос — укажите ссылку или домен сайта.")
    m = _URL_IN_TEXT_RE.search(text)
    if not m:
        raise InvalidTargetError("Не удалось найти домен или ссылку в сообщении.")
    token = m.group(1).rstrip(".,);:!?\"'»]")
    note = (text[: m.start()] + " " + text[m.end() :]).strip(" -—:,.\n\t")
    if "://" not in token:
        token = "https://" + token
    parsed = urlsplit(token)
    if parsed.scheme.lower() not in ("http", "https"):
        raise InvalidTargetError("Поддерживаются только http:// и https:// ссылки.")
    host = (parsed.hostname or "").strip(".").lower()
    if not host:
        raise InvalidTargetError("В ссылке отсутствует домен.")
    try:
        host_ascii = host.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise InvalidTargetError("Некорректный домен.") from exc
    if not _HOST_RE.fullmatch(host_ascii):
        raise InvalidTargetError(f"Некорректный домен: {host_ascii}")
    if host_ascii == "localhost" or host_ascii.endswith(
        (".local", ".internal", ".lan", ".home", ".arpa")
    ):
        raise InvalidTargetError("Локальные домены запрещены.")
    if parsed.port is not None and parsed.port not in (80, 443, 8080, 8443):
        raise InvalidTargetError(f"Нестандартный порт {parsed.port} запрещён для проверки.")
    port_suffix = f":{parsed.port}" if parsed.port else ""
    path = parsed.path or "/"
    query = f"?{parsed.query}" if parsed.query else ""
    return f"{parsed.scheme.lower()}://{host_ascii}{port_suffix}{path}{query}", note


def is_public_ip(addr: str) -> bool:
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return False
    return bool(
        ip.is_global
        and not ip.is_private
        and not ip.is_loopback
        and not ip.is_multicast
        and not ip.is_reserved
    )


def resolve_public_ips(host: str) -> list[str]:
    """Resolve DNS A/AAAA and verify every returned IP is strictly public (anti-SSRF)."""
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except socket.gaierror:
        return []
    ips: list[str] = []
    seen: set[str] = set()
    for info in infos:
        addr = info[4][0]
        if addr not in seen:
            seen.add(addr)
            if not is_public_ip(addr):
                raise InvalidTargetError(f"Домен {host} указывает на непубличный IP ({addr}).")
            ips.append(addr)
    return ips


def filter_exportable_outbounds(full_config: dict) -> list[dict]:
    """Extract only safe outbound objects from an Xray config (zero inbounds/keys/internal tags)."""
    result: list[dict] = []
    seen: set[str] = set()
    for ob in full_config.get("outbounds") or []:
        if not isinstance(ob, dict):
            continue
        tag = str(ob.get("tag") or "").strip()
        if not tag or tag in seen:
            continue
        low = tag.lower()
        if low in _ALLOWED_OUTBOUND_EXACT or low.startswith(_ALLOWED_OUTBOUND_PREFIXES):
            result.append(copy.deepcopy(ob))
            seen.add(tag)
    if "direct" not in seen:
        result.insert(0, {"tag": "direct", "protocol": "freedom", "settings": {}})
    return result


def select_probe_exits(
    outbounds: list[dict],
    *,
    max_exits: int = 4,
) -> list[tuple[str, str]]:
    """Select up to `max_exits` representative exits as (label, outbound_tag)."""
    tags = [str(ob.get("tag") or "") for ob in outbounds if isinstance(ob, dict) and ob.get("tag")]
    chosen: list[tuple[str, str]] = []
    used: set[str] = set()

    def pick(label: str, tag: str | None) -> None:
        if tag and tag not in used and len(chosen) < max_exits:
            chosen.append((label, tag))
            used.add(tag)

    # 1. Direct (FI)
    pick("FI direct", next((t for t in tags if t == "direct"), None))
    # 2. Best relay outbound (prefer NL/DE relay)
    relay_tag = next(
        (t for t in tags if t.lower().startswith("relay") and "нидер" in t.lower()),
        None,
    ) or next((t for t in tags if t.lower().startswith("relay")), None)
    if relay_tag:
        pick(f"relay ({relay_tag})", relay_tag)
    # 3. Cloudflare WARP MASQUE
    pick("warp-masque", next((t for t in tags if t == "warp-masque"), None))
    # 4. Home RU exit
    home_tag = next(
        (t for t in tags if t.lower().startswith(("sub2-", "bybit"))),
        None,
    )
    if home_tag:
        pick(f"home ({home_tag})", home_tag)

    return chosen


def build_ephemeral_xray_config(
    outbounds: list[dict],
    exit_ports: list[tuple[str, int]],
) -> dict:
    """Build an isolated throwaway Xray config exposing loopback SOCKS5 per exit tag.

    Blocks private/loopback destinations via a blackhole rule to prevent SSRF even inside
    the throwaway Xray instance.
    """
    safe_outbounds: list[dict] = []
    for ob in outbounds:
        cloned = copy.deepcopy(ob)
        if cloned.get("tag") == "direct" and cloned.get("protocol") == "freedom":
            # Avoid requiring external geoip.dat; private IPs are blocked explicitly in routing rules.
            cloned["settings"] = {}
        safe_outbounds.append(cloned)
    if not any(ob.get("tag") == "blocked" for ob in safe_outbounds):
        safe_outbounds.append({"tag": "blocked", "protocol": "blackhole", "settings": {}})

    inbounds: list[dict] = []
    rules: list[dict] = [
        {
            "type": "field",
            "ip": [
                "127.0.0.0/8",
                "10.0.0.0/8",
                "172.16.0.0/12",
                "192.168.0.0/16",
                "169.254.0.0/16",
                "::1/128",
                "fc00::/7",
                "fe80::/10",
            ],
            "outboundTag": "blocked",
        }
    ]
    for idx, (outbound_tag, port) in enumerate(exit_ports):
        in_tag = f"diag-socks-{idx}"
        inbounds.append(
            {
                "listen": "127.0.0.1",
                "port": int(port),
                "protocol": "socks",
                "settings": {"auth": "noauth", "udp": False},
                "tag": in_tag,
            }
        )
        rules.append(
            {
                "type": "field",
                "inboundTag": [in_tag],
                "outboundTag": outbound_tag,
            }
        )

    return {
        "log": {"loglevel": "warning"},
        "dns": {
            "servers": ["1.1.1.1", "8.8.8.8"],
            "queryStrategy": "UseIPv4",
        },
        "inbounds": inbounds,
        "outbounds": safe_outbounds,
        "routing": {
            "domainStrategy": "IPIfNonMatch",
            "rules": rules,
        },
    }


def detect_block_signals(status: int, headers: dict[str, str], body_sample: str) -> list[str]:
    signals: list[str] = []
    lower_hdr = {k.lower(): v for k, v in headers.items()}
    server = lower_hdr.get("server", "").lower()
    if "cloudflare" in server or "cf-ray" in lower_hdr:
        signals.append("behind_cloudflare")
    if lower_hdr.get("cf-mitigated"):
        signals.append(f"cf_mitigated:{lower_hdr['cf-mitigated']}")
    if "ddos-guard" in server:
        signals.append("behind_ddos_guard")
    if "qrator" in server:
        signals.append("behind_qrator")
    if status in (403, 429, 451, 503):
        signals.append(f"http_{status}")
    for name, pat in _BLOCK_PATTERNS:
        if pat.search(body_sample[:80_000]):
            signals.append(name)
    return list(dict.fromkeys(signals))


def extract_csp_domains(csp_header: str, base_url: str) -> list[str]:
    """Extract non-noise domains declared in Content-Security-Policy (catches lazy chapter/media CDNs)."""
    if not csp_header:
        return []
    base_host = (urlsplit(base_url).hostname or "").strip(".").lower()
    found: list[str] = []
    seen: set[str] = set()
    for token in re.split(r"[\s;,]+", csp_header):
        tok = token.strip().strip("'\"")
        if not tok or tok.startswith(("data:", "blob:", "ws:", "wss:", "'")):
            continue
        if "://" in tok:
            cand = (urlsplit(tok).hostname or "").strip(".").lower()
        elif "." in tok:
            cand = tok.split("/")[0].split(":")[0].strip(".").lower()
        else:
            continue
        cand = cand.removeprefix("*.")
        if (
            not cand
            or cand == base_host
            or cand in seen
            or not _HOST_RE.fullmatch(cand)
            or is_noise_domain(cand)
            or base_domain(cand) in _FORBIDDEN_ROUTE_ROOTS
        ):
            continue
        seen.add(cand)
        found.append(cand)
    return found[:25]


def classify_network_domains(
    events: list[dict],
    base_url: str,
    *,
    csp_header: str = "",
) -> dict[str, object]:
    """Aggregate Playwright network events by host, separating site/CDN/API from trackers."""
    base_host = (urlsplit(base_url).hostname or "").lower()
    base_root = base_domain(base_host)

    agg: dict[str, dict[str, object]] = {}
    ignored_noise: set[str] = set()

    for ev in events:
        url = str(ev.get("url") or "")
        if not url.startswith(("http://", "https://")):
            continue
        host = (urlsplit(url).hostname or "").strip(".").lower()
        if not host or not _HOST_RE.fullmatch(host):
            continue
        if is_noise_domain(host):
            ignored_noise.add(host)
            continue
        entry = agg.setdefault(
            host,
            {
                "domain": host,
                "root": base_domain(host),
                "requests": 0,
                "ok": 0,
                "failed": 0,
                "statuses": set(),
                "types": set(),
                "bytes": 0,
                "max_ms": 0,
                "errors": set(),
            },
        )
        entry["requests"] = int(entry["requests"]) + 1
        rtype = str(ev.get("resource_type") or "other")
        entry["types"].add(rtype)
        status = int(ev.get("status") or 0)
        err = str(ev.get("error") or "").strip()
        if status:
            entry["statuses"].add(status)
        if err:
            entry["errors"].add(err[:60])
        if err or status >= 400 or status == 0:
            entry["failed"] = int(entry["failed"]) + 1
        else:
            entry["ok"] = int(entry["ok"]) + 1
        entry["bytes"] = int(entry["bytes"]) + max(0, int(ev.get("bytes") or 0))
        entry["max_ms"] = max(int(entry["max_ms"]), int(ev.get("elapsed_ms") or 0))

    def serialize(item: dict[str, object]) -> dict[str, object]:
        return {
            "domain": item["domain"],
            "root": item["root"],
            "requests": item["requests"],
            "ok": item["ok"],
            "failed": item["failed"],
            "statuses": sorted(item["statuses"]),
            "types": sorted(item["types"]),
            "bytes": item["bytes"],
            "max_ms": item["max_ms"],
            "errors": sorted(item["errors"])[:3],
        }

    all_items = [serialize(v) for v in agg.values()]
    all_items.sort(
        key=lambda d: (
            0 if d["failed"] else 1,
            0 if ({"image", "media", "xhr", "fetch"} & set(d["types"])) else 1,
            -int(d["requests"]),
            str(d["domain"]),
        )
    )

    same_site = [d for d in all_items if d["root"] == base_root]
    external = [d for d in all_items if d["root"] != base_root]
    failed_domains = [d for d in all_items if int(d["failed"]) > 0]

    csp_domains = extract_csp_domains(csp_header, base_url)

    # Candidate route rules (unique base_domains excluding forbidden public platforms)
    route_roots: list[str] = []
    for d in (
        [base_root]
        + [str(x["root"]) for x in all_items]
        + [
            base_domain(h)
            for h in csp_domains
            if any(k in h for k in ("img", "cdn", "media", "api", "lib", "static", "storage", "video", "stream"))
        ]
    ):
        if d and d not in route_roots and d not in _FORBIDDEN_ROUTE_ROOTS and _HOST_RE.fullmatch(d):
            route_roots.append(d)

    return {
        "same_site": same_site[:20],
        "external": external[:25],
        "failed": failed_domains[:15],
        "csp_domains": csp_domains,
        "suggested_route_domains": [f"domain:{r}" for r in route_roots[:12]],
        "ignored_noise_count": len(ignored_noise),
    }


def _sanitize_route_domains(raw_domains: object) -> list[str]:
    if not isinstance(raw_domains, list):
        return []
    out: list[str] = []
    for item in raw_domains:
        s = str(item or "").strip().lower()
        host = s.removeprefix("domain:").removeprefix("full:").strip(".")
        if not _HOST_RE.fullmatch(host):
            continue
        if base_domain(host) in _FORBIDDEN_ROUTE_ROOTS or is_noise_domain(host):
            continue
        entry = f"domain:{host}"
        if entry not in out:
            out.append(entry)
    return out[:15]


def build_deepseek_messages(
    report: dict[str, object],
    available_outbounds: list[str] | None = None,
) -> list[dict[str, str]]:
    """Build compact system+user messages for DeepSeek /chat/completions JSON mode."""
    outbounds = available_outbounds or [
        "direct",
        "balancer (relay-германия / relay-нидерланды -> fallback warp-masque)",
        "warp-masque",
        "sub2-vless (домашний RU сервер)",
    ]
    system = (
        "Ты сетевой инженер-диагност для Xray/3x-ui. Тебе передают JSON-отчёт реальной "
        "браузерной проверки (Playwright + Xray) сайта, на который пожаловался пользователь VPN.\n"
        "Доступные outbound-выходы на сервере: " + ", ".join(outbounds) + ".\n"
        "Ответь СТРОГО валидным JSON без markdown-обёртки:\n"
        "{\n"
        '  "summary_ru": "Короткий диагноз в 1-2 предложениях для админа",\n'
        '  "cause": "geo_block|cloudflare_ip|missing_cdn_domains|slow_or_throttled|site_down|client_side|unknown",\n'
        '  "recommended_outbound": "название выхода или none",\n'
        '  "domains_to_route": ["domain:example.com", "domain:cdn.example.com"],\n'
        '  "confidence": "high|medium|low",\n'
        '  "user_reply_ru": "Короткий понятный ответ пользователю"\n'
        "}\n"
        "Никогда не добавляй в domains_to_route общие публичные домены (google.com, cloudflare.com, "
        "github.com, yandex.ru и т.п.) — только домены самого сайта и его API/картинок/плеера."
    )
    return [
        {"role": "system", "content": system},
        {"role": "user", "content": json.dumps(report, ensure_ascii=False)},
    ]


async def call_deepseek_triage(
    report: dict[str, object],
    api_key: str,
    model: str = "deepseek-chat",
    *,
    base_url: str = "https://api.deepseek.com",
    timeout: float = 25.0,
    client: httpx.AsyncClient | None = None,
) -> dict[str, object] | None:
    """Call official DeepSeek API in JSON mode. Returns parsed dict or None on any failure."""
    key = (api_key or "").strip()
    if not key:
        return None
    payload = {
        "model": model or "deepseek-chat",
        "messages": build_deepseek_messages(report),
        "response_format": {"type": "json_object"},
        "temperature": 0.1,
        "max_tokens": 700,
    }
    headers = {
        "Authorization": f"Bearer {key}",
        "Content-Type": "application/json",
    }
    url = base_url.rstrip("/") + "/chat/completions"
    try:
        if client is not None:
            resp = await client.post(url, json=payload, headers=headers, timeout=timeout)
        else:
            async with httpx.AsyncClient(timeout=timeout, trust_env=False) as own:
                resp = await own.post(url, json=payload, headers=headers)
        if resp.status_code != 200:
            log.warning("DeepSeek API returned HTTP %s", resp.status_code)
            return None
        data = resp.json()
        content = data["choices"][0]["message"]["content"]
        parsed = json.loads(content)
        if not isinstance(parsed, dict):
            return None
        return {
            "summary_ru": str(parsed.get("summary_ru") or "").strip()[:500],
            "cause": str(parsed.get("cause") or "unknown").strip()[:40],
            "recommended_outbound": str(parsed.get("recommended_outbound") or "none").strip()[:60],
            "domains_to_route": _sanitize_route_domains(parsed.get("domains_to_route")),
            "confidence": str(parsed.get("confidence") or "low").strip()[:16],
            "user_reply_ru": str(parsed.get("user_reply_ru") or "").strip()[:300],
        }
    except Exception as exc:  # noqa: BLE001 - graceful degradation when LLM fails
        log.warning("DeepSeek triage failed: %s", type(exc).__name__)
        return None


def format_owner_diag_message(
    report: dict[str, object],
    triage: dict[str, object] | None,
    *,
    reporter: str,
    scope: str,
    req_id: int,
) -> tuple[str, str]:
    """Render owner Telegram report (<= 4000 chars) and copyable domain block (<= 256 chars)."""
    host = str(report.get("host") or "")
    target_url = str(report.get("target_url") or "")
    note = str(report.get("user_note") or "").strip()

    lines = [
        f"🛠 Sally VPN • Диагностика #{req_id}",
        f"От: {reporter} · Локация: {scope}",
        f"Сайт: {target_url}",
    ]
    if note:
        lines.append(f"Жалоба: {note[:200]}")

    lines.append("")
    lines.append("📡 Проверка по выходам (Playwright):")
    for ex in report.get("exits") or []:
        if not isinstance(ex, dict):
            continue
        icon = "✅" if ex.get("ok") else "❌"
        label = ex.get("label") or ex.get("outbound") or "?"
        status = ex.get("status") or 0
        ms = ex.get("elapsed_ms") or 0
        sigs = ", ".join(ex.get("block_signals") or [])
        err = str(ex.get("error") or "")[:60]
        detail = f"HTTP {status} · {ms}мс" if status else (err or "timeout")
        if sigs:
            detail += f" ({sigs})"
        lines.append(f"{icon} {label}: {detail}")

    domains: list[str] = []
    if triage:
        lines.append("")
        lines.append(f"🤖 DeepSeek ({triage.get('confidence', 'low')}):")
        if triage.get("summary_ru"):
            lines.append(str(triage["summary_ru"]))
        rec = str(triage.get("recommended_outbound") or "none")
        if rec and rec.lower() != "none":
            lines.append(f"Выход: {rec}")
        domains = list(triage.get("domains_to_route") or [])
    else:
        net = report.get("network") or {}
        if isinstance(net, dict):
            domains = list(net.get("suggested_route_domains") or [])

    if not domains and host:
        domains = [f"domain:{base_domain(host)}"]

    lines.append("")
    lines.append("📋 Домены для правила 3x-ui:")
    lines.extend(domains[:15])

    net = report.get("network") or {}
    if isinstance(net, dict) and net.get("failed"):
        failed_hosts = [str(f.get("domain")) for f in net["failed"][:6] if isinstance(f, dict)]
        if failed_hosts:
            lines.append("")
            lines.append("⚠️ Ошибки подзапросов: " + ", ".join(failed_hosts))

    # Build copy_text <= 256 bytes/chars for Telegram CopyTextButton
    copy_lines: list[str] = []
    total_len = 0
    for d in domains:
        add_len = len(d) + (1 if copy_lines else 0)
        if total_len + add_len > 250:
            break
        copy_lines.append(d)
        total_len += add_len
    copy_text = "\n".join(copy_lines)

    body = "\n".join(lines)[:3950]
    return body, copy_text
