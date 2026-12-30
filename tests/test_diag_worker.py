import asyncio
import importlib.util
import json
import sys
from pathlib import Path

import pytest
from aiohttp.test_utils import TestClient, TestServer

ROOT = Path(__file__).resolve().parents[1]


def _load_module(name: str, rel_path: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel_path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_export_outbounds_script_writes_only_safe_outbounds(tmp_path):
    exporter = _load_module("sally_export_outbounds", "deploy/diag/sally-export-outbounds.py")
    src = tmp_path / "config.json"
    dst = tmp_path / "secrets" / "outbounds.json"
    src.write_text(
        json.dumps(
            {
                "inbounds": [
                    {
                        "port": 443,
                        "settings": {"clients": [{"id": "secret-uuid", "email": "alice"}]},
                        "streamSettings": {"realitySettings": {"privateKey": "TOP_SECRET_PRIVKEY"}},
                    }
                ],
                "outbounds": [
                    {"tag": "direct", "protocol": "freedom"},
                    {"tag": "blocked", "protocol": "blackhole"},
                    {"tag": "dns_out", "protocol": "dns"},
                    {"tag": "warp-masque", "protocol": "masque"},
                    {"tag": "relay-нидерланды", "protocol": "vless"},
                    {"tag": "sub2-vless", "protocol": "vless"},
                ],
            }
        ),
        encoding="utf-8",
    )
    count = exporter.export_outbounds(src, dst)
    assert count == 4
    raw = dst.read_text(encoding="utf-8")
    assert "TOP_SECRET_PRIVKEY" not in raw
    assert "secret-uuid" not in raw
    assert "inbounds" not in raw
    parsed = json.loads(raw)
    assert [o["tag"] for o in parsed["outbounds"]] == [
        "direct",
        "warp-masque",
        "relay-нидерланды",
        "sub2-vless",
    ]


async def test_worker_rejects_ssrf_and_returns_429_when_busy(tmp_path):
    worker = _load_module("sally_diag_worker", "deploy/diag/worker.py")
    obs_file = tmp_path / "outbounds.json"
    obs_file.write_text(
        json.dumps({"outbounds": [{"tag": "direct", "protocol": "freedom"}]}),
        encoding="utf-8",
    )

    gate = asyncio.Event()
    started = asyncio.Event()

    async def slow_runner(url, *, scope="all", note=""):
        started.set()
        await gate.wait()
        return {"target_url": url, "host": "example.com", "exits": [], "network": {}}

    app = worker.create_app(runner=slow_runner, outbounds_file=obs_file)
    async with TestClient(TestServer(app)) as client:
        h = await client.get("/health")
        assert h.status == 200
        hdata = await h.json()
        assert hdata["ok"] is True
        assert hdata["exits"] == ["FI direct"]

        # SSRF blocked
        bad = await client.post("/check", json={"url": "http://127.0.0.1:44444/"})
        assert bad.status == 400

        # Concurrent busy -> 429
        t1 = asyncio.create_task(client.post("/check", json={"url": "https://example.com/"}))
        await started.wait()
        busy = await client.post("/check", json={"url": "https://example.com/"})
        assert busy.status == 429
        assert (await busy.json())["error"] == "busy"
        gate.set()
        r1 = await t1
        assert r1.status == 200
        assert (await r1.json())["host"] == "example.com"


async def test_ephemeral_xray_cleans_up_process_on_error(tmp_path):
    worker = _load_module("sally_diag_worker2", "deploy/diag/worker.py")
    # Create a tiny python sleep script acting as a fake xray that binds a loopback port
    fake_bin = tmp_path / "fake_xray.py"
    fake_bin.write_text(
        "import socket, sys, time\n"
        "s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\n"
        "s.bind(('127.0.0.1', 0))\n"
        "time.sleep(30)\n",
        encoding="utf-8",
    )
    # Test close() terminates an active subprocess and removes temp config file
    proc = await asyncio.create_subprocess_exec(sys.executable, str(fake_bin))
    cfg_file = tmp_path / "tmp.json"
    cfg_file.write_text("{}", encoding="utf-8")
    log_file = tmp_path / "tmp.log"
    log_file.write_text("log", encoding="utf-8")
    ex = worker.EphemeralXray(Path(sys.executable), {}, [])
    ex.proc = proc
    ex.cfg_path = cfg_file
    ex.log_path = log_file
    with pytest.raises(RuntimeError):
        try:
            raise RuntimeError("simulated playwright crash")
        finally:
            await ex.close()
    assert proc.returncode is not None
    assert not cfg_file.exists()
    assert not log_file.exists()


async def test_worker_enforces_overall_check_timeout_and_releases_lock(tmp_path):
    worker = _load_module("sally_diag_worker3", "deploy/diag/worker.py")
    obs_file = tmp_path / "outbounds.json"
    obs_file.write_text(
        json.dumps({"outbounds": [{"tag": "direct", "protocol": "freedom"}]}),
        encoding="utf-8",
    )

    async def stalled_runner(url, *, scope="all", note=""):
        await asyncio.sleep(5)
        return {"target_url": url}

    app = worker.create_app(runner=stalled_runner, outbounds_file=obs_file, check_timeout=0.05)
    async with TestClient(TestServer(app)) as client:
        resp = await client.post("/check", json={"url": "https://example.com/"})
        assert resp.status == 504
        assert (await resp.json())["error"] == "timeout"
        health = await (await client.get("/health")).json()
        assert health["busy"] is False


async def test_worker_hides_internal_exception_details_on_500(tmp_path):
    worker = _load_module("sally_diag_worker4", "deploy/diag/worker.py")
    obs_file = tmp_path / "outbounds.json"
    obs_file.write_text(
        json.dumps({"outbounds": [{"tag": "direct", "protocol": "freedom"}]}),
        encoding="utf-8",
    )

    async def crashing_runner(url, *, scope="all", note=""):
        raise RuntimeError("/opt/sally-vpn/internal-secret-path")

    app = worker.create_app(runner=crashing_runner, outbounds_file=obs_file)
    async with TestClient(TestServer(app)) as client:
        resp = await client.post("/check", json={"url": "https://example.com/"})
        assert resp.status == 500
        body = await resp.json()
        assert body == {"error": "RuntimeError"}
        assert "internal-secret-path" not in json.dumps(body)


def test_export_outbounds_retries_transient_partial_json(tmp_path, monkeypatch):
    exporter = _load_module("sally_export_outbounds_retry", "deploy/diag/sally-export-outbounds.py")
    src = tmp_path / "config.json"
    dst = tmp_path / "outbounds.json"
    src.write_text('{"outbounds": [', encoding="utf-8")

    def finish_write(_delay):
        src.write_text(
            json.dumps({"outbounds": [{"tag": "direct", "protocol": "freedom"}]}),
            encoding="utf-8",
        )

    monkeypatch.setattr(exporter.time, "sleep", finish_write)
    assert exporter.export_outbounds(src, dst) == 1
    assert json.loads(dst.read_text(encoding="utf-8"))["outbounds"][0]["tag"] == "direct"


async def test_ephemeral_xray_cleans_temp_files_when_spawn_fails(tmp_path):
    worker = _load_module("sally_diag_worker5", "deploy/diag/worker.py")
    missing_bin = tmp_path / "nonexistent-xray-bin"
    ex = worker.EphemeralXray(missing_bin, {"inbounds": []}, [19999])
    with pytest.raises(OSError):
        async with ex:
            pass
    assert ex.proc is None
    assert ex.cfg_path is None
    assert ex.log_path is None


async def test_worker_timeout_covers_slow_dns_resolution(tmp_path, monkeypatch):
    import time

    worker = _load_module("sally_diag_worker6", "deploy/diag/worker.py")
    obs_file = tmp_path / "outbounds.json"
    obs_file.write_text(
        json.dumps({"outbounds": [{"tag": "direct", "protocol": "freedom"}]}),
        encoding="utf-8",
    )

    def slow_dns(_host):
        time.sleep(0.25)
        return ["93.184.216.34"]

    async def fast_runner(url, *, scope="all", note=""):
        return {"target_url": url}

    monkeypatch.setattr(worker, "resolve_public_ips", slow_dns)
    app = worker.create_app(runner=fast_runner, outbounds_file=obs_file, check_timeout=0.05)
    async with TestClient(TestServer(app)) as client:
        resp = await client.post("/check", json={"url": "https://example.com/"})
        assert resp.status == 504
        assert (await resp.json())["error"] == "timeout"
