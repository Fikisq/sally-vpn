import asyncio
import ipaddress
import logging
import ssl
import time
from datetime import datetime
from urllib.parse import urlparse
from zoneinfo import ZoneInfo

from sqlalchemy import text

from .panel import PanelError

log = logging.getLogger(__name__)
CERT_CACHE_TTL = 6 * 3600


def pct(obj):
    if obj and obj.get("total"):
        return round(100 * obj["current"] / obj["total"], 1)
    return None


def fmt_uptime(secs):
    if secs is None:
        return "—"
    try:
        total = int(secs)
    except (TypeError, ValueError):
        return "—"
    days, rem = divmod(total, 86400)
    hours = rem // 3600
    if days > 0:
        return f"{days}д {hours}ч"
    if hours > 0:
        return f"{hours}ч"
    return "<1ч"


def _is_hostname(host: str | None) -> bool:
    if not host or "." not in host:
        return False
    try:
        ipaddress.ip_address(host)
        return False
    except ValueError:
        return True


async def probe_cert_days(host: str, port: int = 443, timeout: float = 4.0) -> int | None:
    """Lightweight passive TLS handshake to read X.509 certificate remaining days."""
    if not _is_hostname(host):
        return None
    ctx = ssl.create_default_context()
    writer = None
    try:
        async with asyncio.timeout(timeout):
            _, writer = await asyncio.open_connection(host, port, ssl=ctx, server_hostname=host)
            ssl_obj = writer.get_extra_info("ssl_object")
            cert = ssl_obj.getpeercert() if ssl_obj else None
            not_after = cert.get("notAfter") if cert else None
            if not not_after:
                return None
            exp_ts = ssl.cert_time_to_seconds(not_after)
            return max(0, int((exp_ts - time.time()) // 86400))
    except Exception:  # noqa: BLE001 - never break monitoring on TLS probe failure
        return None
    finally:
        if writer is not None:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception as exc:  # noqa: BLE001
                log.debug("TLS probe close error: %s", type(exc).__name__)


def summarize(master, nodes, settings):
    lines = []
    flags = {}
    for n in [master, *nodes]:
        name = n.get("name") or f"Node {n.get('id', '?')}"
        status = n.get("status", "?")
        stale = (n.get("heartbeatAgeMillis") or 0) > max(180000, settings.poll_seconds * 3000)
        down = status != "online" or stale
        flags[name + " • API"] = down
        if down:
            lines.append(f"🔴 {name} · недоступен")
            continue
        tel = n.get("telemetry") or {}
        metrics = {
            "cpu": n.get("cpuPct"),
            "ram": n.get("memPct"),
            "disk": tel.get("diskPct"),
        }
        for key, v in metrics.items():
            if v is not None:
                flags[name + " • " + key] = v >= getattr(settings, key)
        xr = n.get("xrayState")
        if xr:
            flags[name + " • Xray"] = xr != "running"
        cert = n.get("certDays")
        if cert is not None:
            flags[name + " • TLS"] = cert <= 14

        textmetrics = " · ".join(
            f"{k.upper()} {round(v, 1)}%" if v is not None else f"{k.upper()} —"
            for k, v in metrics.items()
        )
        head_parts = []
        if xr and xr != "running":
            head_parts.append(f"Xray: {xr}")
        online = n.get("onlineCount")
        if online is not None:
            head_parts.append(f"онлайн {online}")
        latency = n.get("latencyMs")
        if latency is not None:
            head_parts.append(f"{latency} мс")
        uptime_text = fmt_uptime(n.get("uptimeSecs"))
        if uptime_text != "—":
            head_parts.append(uptime_text)
        head_suffix = (" · " + " · ".join(head_parts)) if head_parts else ""

        cert_text = f" · TLS {cert} д" if cert is not None else ""
        xr_icon = "🟢" if xr == "running" else ("🔴" if xr else "⚪")
        lines.append(f"{xr_icon} {name}{head_suffix}\n{textmetrics}{cert_text}")
    return "\n\n".join(lines), flags


class Monitor:
    def __init__(self, db, panel, notify, master_url=None, probe_tls=True):
        self.db = db
        self.panel = panel
        self.notify = notify
        self.master_host = urlparse(master_url).hostname if master_url else None
        self.probe_tls = probe_tls
        self._cert_cache: dict[tuple[str, int], tuple[float, int | None]] = {}
        self._lock = asyncio.Lock()
        self.summary = "Нет данных / No data"

    async def _cached_cert_days(self, host: str | None, port: int = 443) -> int | None:
        if not self.probe_tls or not _is_hostname(host):
            return None
        key = (host, port)
        now = time.monotonic()
        cached = self._cert_cache.get(key)
        if cached and now - cached[0] < CERT_CACHE_TTL:
            return cached[1]
        days = await probe_cert_days(host, port)
        # Cache positive results for 6h; retry failures after 15m
        ttl_offset = 0 if days is not None else CERT_CACHE_TTL - 900
        self._cert_cache[key] = (now - ttl_offset, days)
        return days

    async def poll(self):
        if self._lock.locked():
            return
        async with self._lock:
            settings = await self.db.settings()
            flags = {"3x-ui API": False}
            try:
                fleet = await self.panel.call("nodes/overview")
                status = await self.panel.call("server/status")
                master_cert = status.get("certDays")
                if master_cert is None and self.master_host:
                    master_cert = await self._cached_cert_days(self.master_host, 443)
                master = {
                    "name": "Master",
                    "status": "online",
                    "cpuPct": status.get("cpu"),
                    "memPct": pct(status.get("mem")),
                    "telemetry": {"diskPct": pct(status.get("disk"))},
                    "xrayState": (status.get("xray") or {}).get("state"),
                    "uptimeSecs": status.get("uptime"),
                    "onlineCount": fleet["master"]["counts"].get("onlineCount"),
                    "certDays": master_cert,
                }
                nodes = []
                for raw_node in fleet["nodes"]:
                    node = dict(raw_node)
                    if node.get("certDays") is None and node.get("status") == "online":
                        addr = node.get("address")
                        if _is_hostname(addr):
                            node["certDays"] = await self._cached_cert_days(addr, 443)
                    nodes.append(node)
                summary, values = summarize(master, nodes, settings)
                now_local = datetime.now(ZoneInfo(settings.timezone)).strftime("%d.%m %H:%M")
                self.summary = f"📡 Серверы • {now_local}\n\n" + summary
                flags.update(values)
            except (OSError, ValueError, TypeError, KeyError, AttributeError, PanelError):
                flags = {"3x-ui API": True}
                self.summary = "⚠️ 3x-ui API • нет данных / no data"
            await self.alerts(flags)

    async def alerts(self, flags):
        old = {r["name"]: r for r in await self.db.rows("SELECT * FROM alerts")}
        for key, bad in flags.items():
            row = old.get(key, {})
            prev_failures = row.get("failures", 0)
            prev_active = bool(row.get("active"))
            failures = min(3, prev_failures + 1) if bad else 0
            active = failures >= 3
            if prev_active != active:
                try:
                    await self.notify(("⚠️ " if active else "✅ ") + key)
                except Exception as exc:  # noqa: BLE001 - retry alert on next poll
                    log.warning("Alert delivery failed for %s: %s", key, type(exc).__name__)
                    continue
            if failures != prev_failures or prev_active != active:
                async with self.db.write() as c:
                    await c.execute(
                        text("INSERT OR REPLACE INTO alerts VALUES(:k,:n,:a)"),
                        {"k": key, "n": failures, "a": int(active)},
                    )
