"""Isolated Playwright + ephemeral Xray diagnostic HTTP worker.

Listens only inside the internal Docker network (default 0.0.0.0:8090, never published
to host ports). Enforces strictly 1 concurrent check, anti-SSRF validation, and full
process cleanup in `finally`.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import socket
import tempfile
import time
from contextlib import suppress
from pathlib import Path
from typing import Self
from urllib.parse import urlsplit

from aiohttp import web

from vps_bot.site_diag import (
    USER_AGENT,
    InvalidTargetError,
    base_domain,
    build_ephemeral_xray_config,
    classify_network_domains,
    detect_block_signals,
    extract_url_and_note,
    resolve_public_ips,
    select_probe_exits,
)

log = logging.getLogger("sally.diag")

XRAY_BIN = Path(os.environ.get("DIAG_XRAY_BIN", "/opt/xray/xray"))
OUTBOUNDS_FILE = Path(os.environ.get("DIAG_OUTBOUNDS_FILE", "/run/diag/outbounds.json"))
PORT_BASE = int(os.environ.get("DIAG_SOCKS_BASE_PORT", "18081"))
LISTEN_HOST = os.environ.get("DIAG_LISTEN_HOST", "0.0.0.0")
LISTEN_PORT = int(os.environ.get("DIAG_LISTEN_PORT", "8090"))
NAV_TIMEOUT_MS = int(os.environ.get("DIAG_NAV_TIMEOUT_MS", "12000"))
SETTLE_MS = int(os.environ.get("DIAG_SETTLE_MS", "2500"))
CHECK_TIMEOUT_S = float(os.environ.get("DIAG_CHECK_TIMEOUT_S", "65"))


def load_sanitized_outbounds(path: Path = OUTBOUNDS_FILE) -> list[dict]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(data, dict):
        return list(data.get("outbounds") or [])
    if isinstance(data, list):
        return list(data)
    return []


async def _wait_tcp_port(port: int, timeout: float = 5.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            _reader, writer = await asyncio.wait_for(
                asyncio.open_connection("127.0.0.1", port), timeout=0.5
            )
            writer.close()
            with suppress(Exception):
                await writer.wait_closed()
            return True
        except OSError:
            await asyncio.sleep(0.15)
    return False


class EphemeralXray:
    """Async context manager that runs a temporary xray process and always cleans it up."""

    def __init__(self, xray_bin: Path, config: dict, ports: list[int]) -> None:
        self.xray_bin = xray_bin
        self.config = config
        self.ports = ports
        self.proc: asyncio.subprocess.Process | None = None
        self.cfg_path: Path | None = None
        self.log_path: Path | None = None

    async def __aenter__(self) -> Self:
        tmp_dir = tempfile.gettempdir()
        try:
            fd, name = tempfile.mkstemp(prefix="diag-xray-", suffix=".json", dir=tmp_dir)
            self.cfg_path = Path(name)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(self.config, fh, ensure_ascii=False)
            log_fd, log_name = tempfile.mkstemp(prefix="diag-xray-", suffix=".log", dir=tmp_dir)
            self.log_path = Path(log_name)
            # Redirect stdout/stderr to a temp file rather than an unread PIPE so chatty
            # Xray warnings during multi-exit probes can never fill the 64 KiB pipe buffer.
            with os.fdopen(log_fd, "wb") as log_fh:
                self.proc = await asyncio.create_subprocess_exec(
                    str(self.xray_bin),
                    "run",
                    "-c",
                    str(self.cfg_path),
                    stdout=log_fh,
                    stderr=log_fh,
                )
            for port in self.ports:
                ok = await _wait_tcp_port(port, timeout=6.0)
                if not ok:
                    err_out = ""
                    if self.log_path and self.log_path.is_file():
                        with suppress(OSError):
                            err_out = self.log_path.read_text(
                                encoding="utf-8", errors="replace"
                            ).strip()[:300]
                    raise RuntimeError(f"Ephemeral xray did not bind 127.0.0.1:{port}: {err_out}")
        except BaseException:
            await self.close()
            raise
        return self

    async def close(self) -> None:
        if self.proc is not None:
            if self.proc.returncode is None:
                with suppress(ProcessLookupError):
                    self.proc.terminate()
                try:
                    await asyncio.wait_for(self.proc.wait(), timeout=2.0)
                except TimeoutError:
                    with suppress(ProcessLookupError):
                        self.proc.kill()
                    with suppress(Exception):
                        await self.proc.wait()
            self.proc = None
        if self.cfg_path is not None:
            with suppress(OSError):
                self.cfg_path.unlink(missing_ok=True)
            self.cfg_path = None
        if self.log_path is not None:
            with suppress(OSError):
                self.log_path.unlink(missing_ok=True)
            self.log_path = None

    async def __aexit__(self, *_exc) -> None:
        await self.close()


async def _probe_exit_in_browser(
    browser,
    *,
    label: str,
    outbound_tag: str,
    socks_port: int,
    url: str,
) -> tuple[dict[str, object], list[dict[str, object]]]:
    t0 = time.monotonic()
    events: list[dict[str, object]] = []
    req_start: dict[int, float] = {}
    dns_safe_cache: dict[str, bool] = {}

    context = await browser.new_context(
        proxy={"server": f"socks5://127.0.0.1:{socks_port}"},
        user_agent=USER_AGENT,
        locale="ru-RU",
        viewport={"width": 1366, "height": 768},
        ignore_https_errors=False,
    )
    try:
        page = await context.new_page()

        async def guard_route(route) -> None:
            req_url = route.request.url
            if not req_url.startswith(("http://", "https://")):
                await route.abort("blockedbyclient")
                return
            host = (urlsplit(req_url).hostname or "").strip(".").lower()
            if not host or host == "localhost" or host.endswith(
                (".local", ".internal", ".lan", ".home", ".arpa")
            ):
                await route.abort("blockedbyclient")
                return
            safe = dns_safe_cache.get(host)
            if safe is None:
                try:
                    # Only block obvious private IPs resolved locally; remote DNS handles public names.
                    await asyncio.to_thread(resolve_public_ips, host)
                    safe = True
                except InvalidTargetError:
                    safe = False
                except socket.gaierror:
                    safe = True
                dns_safe_cache[host] = safe
            if not safe:
                await route.abort("blockedbyclient")
                return
            await route.continue_()

        await page.route("**/*", guard_route)

        def on_request(req) -> None:
            req_start[id(req)] = time.monotonic()

        def on_response(resp) -> None:
            started = req_start.pop(id(resp.request), t0)
            cl = resp.headers.get("content-length") or "0"
            try:
                size_b = int(cl)
            except ValueError:
                size_b = 0
            events.append(
                {
                    "url": resp.url,
                    "resource_type": resp.request.resource_type,
                    "status": resp.status,
                    "bytes": size_b,
                    "elapsed_ms": int((time.monotonic() - started) * 1000),
                    "error": "",
                }
            )

        def on_failed(req) -> None:
            started = req_start.pop(id(req), t0)
            events.append(
                {
                    "url": req.url,
                    "resource_type": req.resource_type,
                    "status": 0,
                    "bytes": 0,
                    "elapsed_ms": int((time.monotonic() - started) * 1000),
                    "error": str(req.failure or "failed")[:80],
                }
            )

        page.on("request", on_request)
        page.on("response", on_response)
        page.on("requestfailed", on_failed)

        resp = await page.goto(url, wait_until="domcontentloaded", timeout=NAV_TIMEOUT_MS)
        # Allow lazy SPA scripts, API calls, and images to fire.
        await page.wait_for_timeout(SETTLE_MS)

        title = ""
        with suppress(Exception):
            title = (await page.title() or "").strip()[:120]

        # If a JS challenge page appeared (Cloudflare/DDoS-Guard), give it one extra settle window.
        if any(k in title.lower() for k in ("just a moment", "ddos-guard", "проверка браузера")):
            await page.wait_for_timeout(3500)
            with suppress(Exception):
                title = (await page.title() or "").strip()[:120]

        body_sample = ""
        with suppress(Exception):
            body_sample = (await page.content())[:60_000]

        status = resp.status if resp is not None else 0
        headers = {k.lower(): v for k, v in resp.headers.items()} if resp is not None else {}
        csp = headers.get("content-security-policy") or headers.get("content-security-policy-report-only") or ""
        signals = detect_block_signals(status, headers, body_sample)
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        hard_block = any(
            s in signals
            for s in (
                "cloudflare_challenge",
                "ddos_guard_geoblock",
                "geo_block",
                "access_denied",
            )
        )
        ok = (200 <= status < 400) and not hard_block
        return (
            {
                "label": label,
                "outbound": outbound_tag,
                "ok": ok,
                "status": status,
                "final_url": page.url,
                "title": title,
                "elapsed_ms": elapsed_ms,
                "server": str(headers.get("server") or "")[:60],
                "cf_ray": str(headers.get("cf-ray") or "")[:40],
                "block_signals": signals,
                "requests_total": len(events),
                "requests_failed": sum(1 for e in events if e["error"] or int(e["status"]) >= 400),
                "error": "",
                "_csp": csp,
            },
            events,
        )
    except Exception as exc:  # noqa: BLE001 - capture browser/proxy errors cleanly per exit
        return (
            {
                "label": label,
                "outbound": outbound_tag,
                "ok": False,
                "status": 0,
                "final_url": "",
                "title": "",
                "elapsed_ms": int((time.monotonic() - t0) * 1000),
                "server": "",
                "cf_ray": "",
                "block_signals": [],
                "requests_total": len(events),
                "requests_failed": sum(1 for e in events if e["error"] or int(e["status"]) >= 400),
                "error": f"{type(exc).__name__}: {str(exc)[:160]}",
            },
            events,
        )
    finally:
        with suppress(Exception):
            await context.close()


async def run_full_browser_check(
    raw_url: str,
    *,
    scope: str = "all",
    note: str = "",
    xray_bin: Path = XRAY_BIN,
    outbounds_file: Path = OUTBOUNDS_FILE,
    resolved_ips: list[str] | None = None,
) -> dict[str, object]:
    """Run Playwright across all selected outbounds using a throwaway Xray process."""
    url, extracted_note = extract_url_and_note(raw_url)
    final_note = (note or extracted_note).strip()[:400]
    host = (urlsplit(url).hostname or "").lower()
    ips = (
        list(resolved_ips)
        if resolved_ips is not None
        else await asyncio.to_thread(resolve_public_ips, host)
    )

    outbounds = load_sanitized_outbounds(outbounds_file)
    exits = select_probe_exits(outbounds, max_exits=4)
    if not exits:
        raise RuntimeError("No usable outbounds found in outbounds.json")

    exit_ports = [(tag, PORT_BASE + idx) for idx, (_label, tag) in enumerate(exits)]
    xray_cfg = build_ephemeral_xray_config(outbounds, exit_ports)

    from playwright.async_api import async_playwright

    exit_results: list[dict[str, object]] = []
    best_events: list[dict[str, object]] = []
    best_url = url
    best_csp = ""
    best_score = (-1, -1)

    async with (
        EphemeralXray(xray_bin, xray_cfg, [p for _, p in exit_ports]),
        async_playwright() as pw,
    ):
        browser = await pw.chromium.launch(
            headless=True,
            args=[
                "--no-sandbox",
                "--disable-dev-shm-usage",
                "--disable-gpu",
                "--disable-blink-features=AutomationControlled",
            ],
        )
        try:
            for (label, tag), (_t, port) in zip(exits, exit_ports, strict=True):
                res, evs = await _probe_exit_in_browser(
                    browser,
                    label=label,
                    outbound_tag=tag,
                    socks_port=port,
                    url=url,
                )
                csp_val = str(res.pop("_csp", "") or "")
                exit_results.append(res)
                score = (1 if res["ok"] else 0, len(evs))
                if score > best_score:
                    best_score = score
                    best_events = evs
                    best_url = str(res.get("final_url") or url)
                    best_csp = csp_val
        finally:
            with suppress(Exception):
                await browser.close()

    network = classify_network_domains(best_events, best_url, csp_header=best_csp)
    return {
        "target_url": url,
        "host": host,
        "base_domain": base_domain(host),
        "resolved_ips": ips[:6],
        "reported_scope": scope,
        "user_note": final_note,
        "exits": exit_results,
        "network": network,
    }


def create_app(
    runner=run_full_browser_check,
    *,
    outbounds_file: Path = OUTBOUNDS_FILE,
    check_timeout: float = CHECK_TIMEOUT_S,
) -> web.Application:
    lock = asyncio.Lock()

    async def health(_request: web.Request) -> web.Response:
        exits: list[str] = []
        with suppress(Exception):
            obs = load_sanitized_outbounds(outbounds_file)
            exits = [label for label, _ in select_probe_exits(obs, max_exits=4)]
        return web.json_response({"ok": True, "busy": lock.locked(), "exits": exits})

    async def check(request: web.Request) -> web.Response:
        if lock.locked():
            return web.json_response({"error": "busy"}, status=429)
        try:
            body = await request.json()
        except Exception:  # noqa: BLE001
            return web.json_response({"error": "invalid json"}, status=400)
        raw_url = str(body.get("url") or "").strip()
        scope = str(body.get("scope") or "all").strip()[:64]
        note = str(body.get("note") or "").strip()[:400]
        try:
            url, extra_note = extract_url_and_note(raw_url)
        except InvalidTargetError as exc:
            return web.json_response({"error": str(exc)}, status=400)

        try:
            async with asyncio.timeout(check_timeout):
                resolved_ips = await asyncio.to_thread(
                    resolve_public_ips, (urlsplit(url).hostname or "").lower()
                )
                # Re-check atomically (no await between check and acquire) to prevent 429 race.
                if lock.locked():
                    return web.json_response({"error": "busy"}, status=429)
                async with lock:
                    if runner is run_full_browser_check:
                        report = await runner(
                            url, scope=scope, note=note or extra_note, resolved_ips=resolved_ips
                        )
                    else:
                        report = await runner(url, scope=scope, note=note or extra_note)
            return web.json_response(report)
        except InvalidTargetError as exc:
            return web.json_response({"error": str(exc)}, status=400)
        except TimeoutError:
            log.warning("Diagnostic check timed out after %.1fs", check_timeout)
            return web.json_response({"error": "timeout"}, status=504)
        except Exception as exc:
            log.exception("Diagnostic check failed")
            return web.json_response({"error": type(exc).__name__}, status=500)

    app = web.Application()
    app.router.add_get("/health", health)
    app.router.add_post("/check", check)
    return app


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    app = create_app()
    web.run_app(app, host=LISTEN_HOST, port=LISTEN_PORT, access_log=None)


if __name__ == "__main__":
    main()
