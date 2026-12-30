import asyncio
import copy
import gzip
import hashlib
import logging
import re
import shutil
import tarfile
import tempfile
import tomllib
from datetime import datetime
from pathlib import Path, PurePosixPath
from zoneinfo import ZoneInfo

import asyncssh
import google_auth_httplib2
import httplib2
import pyrage
import pyzipper
from aiogram.types import BufferedInputFile, InlineKeyboardButton, InlineKeyboardMarkup
from google.oauth2.credentials import Credentials
from googleapiclient.discovery import build
from googleapiclient.errors import HttpError
from googleapiclient.http import MediaFileUpload
from sqlalchemy import Column, MetaData, Table, Text, delete, select, update
from sqlalchemy.dialects.sqlite import insert

from .db import audit

PART = 45_000_000
DRIVE_HTTP_TIMEOUT = 60
SFTP_TIMEOUT = 900
HOST_PATTERN = r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}"
log = logging.getLogger(__name__)

# A NULL ref reserves the destination until delivery is confirmed.
deliveries = Table(
    "deliveries",
    MetaData(),
    Column("run", Text, primary_key=True),
    Column("host", Text, primary_key=True),
    Column("target", Text, primary_key=True),
    Column("ref", Text),
    Column("digest", Text),
)


def backup_hosts(config):
    """Use the declared inventory, or the host sections in an older config."""
    reserved = {"drive", "debian", "telegram"}
    hosts = config.get("hosts")
    if "hosts" not in config:
        hosts = [name for name, value in config.items() if isinstance(value, dict) and name not in reserved]
    if not isinstance(hosts, list) or not hosts:
        raise ValueError("Configure at least one source host in backup.toml")
    if any(
        not isinstance(name, str)
        or not re.fullmatch(HOST_PATTERN, name)
        or name in reserved
        or not isinstance(config.get(name), dict)
        for name in hosts
    ) or len(set(hosts)) != len(hosts):
        raise ValueError("Invalid or duplicate source host in backup.toml")
    return tuple(hosts)


def expired(runs):
    ordered = sorted(set(runs), reverse=True)
    monthly = {}
    weekly = {}
    for run in ordered:
        date = datetime.strptime(run, "%Y%m%d-%H%M%S")
        monthly.setdefault(run[:6], run)
        weekly.setdefault(date.isocalendar()[:2], run)
    return set(ordered) - set(list(weekly.values())[:8]) - set(list(monthly.values())[:6])


def connect(host):
    return asyncssh.connect(
        host["address"],
        port=host.get("port", 22),
        username=host["user"],
        known_hosts=host["known_hosts"],
        client_keys=[host["key"]],
        agent_path=None,
        config=None,
        connect_timeout=15,
        encoding=None,
    )


def encrypt(reader, path, key):
    with reader, path.open("xb") as writer:
        pyrage.encrypt_io(reader, writer, [pyrage.x25519.Recipient.from_str(key)])


async def collect_raw(host, path):
    """Stream one host's gzipped tar export over SSH into a temporary local file."""
    async with (
        connect(host) as ssh,
        ssh.create_process("personal-bot-export", stderr=asyncssh.DEVNULL, encoding=None) as proc,
    ):
        size = 0
        with path.open("wb") as out:
            while chunk := await proc.stdout.read(131072):
                size += len(chunk)
                await asyncio.to_thread(out.write, chunk)
        await proc.wait_closed()
        if proc.exit_status != 0 or not size:
            raise OSError("Export failed")


def _clean_rel_path(name: str) -> str:
    pure = PurePosixPath(name.lstrip("/"))
    if ".." in pure.parts:
        raise ValueError(f"Unsafe archive member: {name}")
    return pure.as_posix() if pure.parts else ""


def _iter_host_tar_members(host_archives: list[tuple[str, Path]]):
    """Yield (host, rel_path, member, src_tar) for every valid member in host archives."""
    for host, src_path in host_archives:
        with tarfile.open(src_path, mode="r:gz") as src:
            for member in src.getmembers():
                rel = _clean_rel_path(member.name)
                if not rel:
                    continue
                yield host, rel, member, src


def bundle_hosts(host_archives: list[tuple[str, Path]], out_age: Path, recipient: str):
    """Merge per-host .tar.gz archives into one foldered .tar.gz.age (host/...)."""
    if not host_archives:
        raise ValueError("No host archives to bundle")
    with tempfile.TemporaryFile(dir=out_age.parent) as raw_out:
        with (
            gzip.GzipFile(fileobj=raw_out, mode="wb", compresslevel=2) as gz_out,
            tarfile.open(fileobj=gz_out, mode="w|") as dst,
        ):
            for host, rel, member, src in _iter_host_tar_members(host_archives):
                new_info = copy.copy(member)
                # Rebuild long PAX paths after prepending the host directory.
                new_info.pax_headers = member.pax_headers.copy()
                new_info.pax_headers.pop("path", None)
                new_info.pax_headers.pop("linkpath", None)
                new_info.name = f"{host}/{rel}"
                if member.islnk() and member.linkname:
                    link_rel = _clean_rel_path(member.linkname)
                    if link_rel:
                        new_info.linkname = f"{host}/{link_rel}"
                if member.isfile():
                    fobj = src.extractfile(member)
                    if fobj is None:
                        continue
                    with fobj:
                        dst.addfile(new_info, fobj)
                else:
                    dst.addfile(new_info)
        raw_out.seek(0)
        encrypt(raw_out, out_age, recipient)


def bundle_hosts_zip(host_archives: list[tuple[str, Path]], out_zip: Path, password: str):
    """Merge per-host .tar.gz archives into one AES-256 password-protected .zip (host/...)."""
    if not host_archives:
        raise ValueError("No host archives to bundle")
    if not password:
        raise ValueError("Empty zip_password")
    with pyzipper.AESZipFile(
        out_zip,
        mode="w",
        compression=pyzipper.ZIP_DEFLATED,
        compresslevel=6,
        encryption=pyzipper.WZ_AES,
    ) as zf:
        zf.setpassword(password.encode("utf-8"))
        zf.setencryption(pyzipper.WZ_AES, nbits=256)
        for host, rel, member, src in _iter_host_tar_members(host_archives):
            if not (member.isfile() or member.isdir()):
                continue
            dt = datetime.fromtimestamp(max(member.mtime or 0, 315532800))
            suffix = "/" if member.isdir() else ""
            zinfo = zf.zipinfo_cls(
                filename=f"{host}/{rel}{suffix}",
                date_time=(dt.year, dt.month, dt.day, dt.hour, dt.minute, dt.second),
            )
            zinfo.compress_type = pyzipper.ZIP_DEFLATED
            zinfo.create_system = 3  # Unix permissions preserved
            if member.isdir():
                zinfo.external_attr = ((member.mode | 0o040000) << 16) | 0x10
                zf.writestr(zinfo, b"")
                continue
            fobj = src.extractfile(member)
            if fobj is None:
                raise ValueError(f"Unreadable archive member: {rel}")
            zinfo.external_attr = ((member.mode & 0xFFFF) | 0o100000) << 16
            zinfo.file_size = member.size
            with fobj, zf.open(zinfo, "w") as out:
                shutil.copyfileobj(fobj, out, length=131072)


def checksum(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def drive(config, path, digest, remove=None):
    creds = Credentials.from_authorized_user_file(config["oauth"])
    authed_http = google_auth_httplib2.AuthorizedHttp(
        creds, http=httplib2.Http(timeout=DRIVE_HTTP_TIMEOUT)
    )
    with build("drive", "v3", http=authed_http, cache_discovery=False) as service:
        files = service.files()
        if remove:
            try:
                files.update(fileId=remove, body={"trashed": True}).execute()
            except HttpError as exc:
                if getattr(exc.resp, "status", None) != 404:
                    raise
            return None
        folder = config["folder"]
        media = MediaFileUpload(
            str(path), mimetype="application/octet-stream", resumable=True, chunksize=4 * 1024**2
        )
        result = files.create(
            body={"name": path.name, "parents": [folder]},
            media_body=media,
            fields="id,sha256Checksum",
        ).execute(num_retries=2)
        if result.get("sha256Checksum") != digest:
            file_id = result.get("id")
            if file_id:
                try:
                    files.update(fileId=file_id, body={"trashed": True}).execute()
                except Exception as exc:  # noqa: BLE001 - best-effort orphan cleanup
                    log.warning("Drive orphan cleanup failed: %s", type(exc).__name__)
            raise OSError("Drive checksum")
        return result["id"]


async def _sftp_checksum(sftp, path):
    digest = hashlib.sha256()
    async with sftp.open(path, "rb") as remote:
        while chunk := await remote.read(262144):
            digest.update(chunk)
    return digest.hexdigest()


async def debian(config, path, digest, remove=None):
    async with connect(config) as ssh, ssh.start_sftp_client() as sftp:
        folder = config["folder"].rstrip("/")
        if remove:
            if Path(remove).name != remove or not remove.endswith((".age", ".zip")):
                raise ValueError()
            try:
                await sftp.remove(folder + "/" + remove)
            except asyncssh.SFTPNoSuchFile:
                pass
            return None
        dest = folder + "/" + path.name
        # A previous attempt can complete the rename before losing its response.
        try:
            existing_digest = await _sftp_checksum(sftp, dest)
        except asyncssh.SFTPNoSuchFile:
            pass
        else:
            if existing_digest != digest:
                raise FileExistsError("SFTP destination checksum mismatch")
            return path.name

        part = dest + ".part"
        try:
            await sftp.put(str(path), part)
            if await _sftp_checksum(sftp, part) != digest:
                raise OSError("SFTP checksum")
            await sftp.rename(part, dest)
        except BaseException:
            try:
                await sftp.remove(part)
            except Exception as exc:  # noqa: BLE001 - best-effort cleanup of partial upload
                log.warning("SFTP partial cleanup failed: %s", type(exc).__name__)
            raise
        return path.name


async def telegram(bot, uid, path, digest, part_size=PART):
    ids = []
    size = path.stat().st_size
    count = max(1, (size + part_size - 1) // part_size)
    with path.open("rb") as f:
        for i in range(count):
            name = path.name if count == 1 else f"{path.name}.{i + 1:04d}"
            data = await asyncio.to_thread(f.read, part_size)
            msg = await bot.send_document(
                uid,
                BufferedInputFile(data, filename=name),
                caption=f"{path.name} • {i + 1}/{count}\nSHA256 {digest}",
                request_timeout=300,
            )
            ids.append(str(msg.message_id))
    return ",".join(ids)


async def retry(action, attempts):
    for i in range(attempts):
        try:
            return await action()
        except Exception:
            if i + 1 == attempts:
                raise
            await asyncio.sleep(2**i)


class Backups:
    def __init__(self, db, bot, cfg):
        self.db = db
        self.bot = bot
        self.cfg = cfg
        self.lock = asyncio.Lock()
        self.task: asyncio.Task | None = None
        self.last_run: str | None = None
        self.last_report: str | None = None
        self.config: dict = {}

    @property
    def running(self) -> bool:
        return self.lock.locked() or (self.task is not None and not self.task.done())

    async def transfer(self, target, path, digest, remove=None):
        if target == "telegram":
            if remove is not None:
                raise ValueError("Telegram backups are not rotated")
            return await telegram(self.bot, self.cfg.owner_id, path, digest)
        if target == "drive":
            return await asyncio.to_thread(drive, self.config[target], path, digest, remove)
        if target == "debian":
            async with asyncio.timeout(SFTP_TIMEOUT):
                return await debian(self.config[target], path, digest, remove)
        raise ValueError("Unknown backup destination")

    async def recover_sftp(self, config=None):
        """Confirm completed SFTP renames using the SHA-256 saved before upload."""
        try:
            if config is None:
                if not self.cfg.backup_config:
                    return
                config = tomllib.loads(self.cfg.backup_config.read_text(encoding="utf-8"))
            if "debian" not in config:
                return

            pending = (
                (deliveries.c.target == "debian")
                & deliveries.c.ref.is_(None)
                & deliveries.c.digest.is_not(None)
            )
            async with self.db.engine.connect() as conn:
                rows = (
                    await conn.execute(
                        select(deliveries.c.run, deliveries.c.host, deliveries.c.digest).where(pending)
                    )
                ).all()
            if not rows:
                return

            target = config["debian"]
            folder = target["folder"].rstrip("/")
            async with (
                asyncio.timeout(SFTP_TIMEOUT),
                connect(target) as ssh,
                ssh.start_sftp_client() as sftp,
            ):
                for run, host, digest in rows:
                    if not re.fullmatch(r"[0-9]{8}-[0-9]{6}", run or "") or not re.fullmatch(
                        HOST_PATTERN, host or ""
                    ):
                        continue
                    if host == "fleet":
                        names = (f"sally-vpn-{run}.zip", f"sally-vpn-{run}.tar.gz.age")
                    else:
                        names = (f"{host}-{run}.tar.gz.age",)
                    for name in names:
                        try:
                            remote_digest = await _sftp_checksum(sftp, folder + "/" + name)
                        except asyncssh.SFTPNoSuchFile:
                            continue
                        if remote_digest != digest:
                            continue
                        async with self.db.write() as conn:
                            await conn.execute(
                                update(deliveries)
                                .where(
                                    pending,
                                    deliveries.c.run == run,
                                    deliveries.c.host == host,
                                    deliveries.c.digest == digest,
                                )
                                .values(ref=name)
                            )
                        break
        except Exception as exc:  # noqa: BLE001 - recovery must not block startup or fresh backups
            log.warning("SFTP backup recovery failed: %s", type(exc).__name__)

    async def rotate(self, host, target):
        stored = (
            (deliveries.c.host == host)
            & (deliveries.c.target == target)
            & deliveries.c.ref.is_not(None)
        )
        async with self.db.engine.connect() as conn:
            rows = (
                await conn.execute(select(deliveries.c.run, deliveries.c.ref).where(stored))
            ).mappings().all()
        if len(rows) <= 1:
            return
        old = expired([r["run"] for r in rows])
        remaining = len(rows)
        for r in rows:
            if r["run"] in old and remaining > 1:
                await self.transfer(target, None, None, r["ref"])
                async with self.db.write() as c:
                    await c.execute(delete(deliveries).where(stored, deliveries.c.run == r["run"]))
                remaining -= 1

    async def deliver(self, run, host, path, attempts, allow_rotate=True):
        digest = await asyncio.to_thread(checksum, path)
        report = []
        for target in ("drive", "debian", "telegram"):
            key = (
                (deliveries.c.run == run)
                & (deliveries.c.host == host)
                & (deliveries.c.target == target)
            )
            try:
                async with self.db.write() as conn:
                    result = await conn.execute(
                        insert(deliveries)
                        .values(run=run, host=host, target=target, digest=digest)
                        .on_conflict_do_nothing(index_elements=["run", "host", "target"])
                    )
                    if not result.rowcount:
                        previous = (
                            await conn.execute(
                                select(deliveries.c.ref, deliveries.c.digest).where(key)
                            )
                        ).one()
                        if previous.digest != digest:
                            report.append(f"⚠️ {target} (архив с этим именем имеет другой SHA-256)")
                        elif previous.ref is None:
                            report.append(f"⚠️ {target} (доставка ещё не подтверждена)")
                        else:
                            report.append(f"✅ {target} (уже доставлен)")
                        continue

                async def send(target=target):
                    return await self.transfer(target, path, digest)

                # Only SFTP (.part + atomic rename) is safely idempotent across outer
                # retries; Drive uses single-thread resumable retries and multi-part
                # Telegram uploads must not be replayed from part 1.
                if target == "debian":
                    ref = await retry(send, attempts)
                else:
                    ref = await send()

                async def confirm(key=key, ref=ref):
                    async with self.db.write() as conn:
                        await conn.execute(update(deliveries).where(key).values(ref=ref))

                await retry(confirm, attempts)
            except Exception as exc:  # noqa: BLE001 - isolate each destination and host
                report.append(f"⚠️ {target} ({type(exc).__name__})")
                continue
            if target != "telegram" and allow_rotate:
                try:
                    await self.rotate(host, target)
                except Exception as exc:  # noqa: BLE001 - keep fresh backup marked delivered
                    log.warning("Rotation failed for %s/%s: %s", host, target, type(exc).__name__)
                    report.append(f"✅ {target} (⚠️ ротация)")
                    continue
            report.append("✅ " + target)
        return " ".join(report)

    async def run(self, manual=False):
        if self.lock.locked() or not self.cfg.backup_config:
            return False
        async with self.lock:
            self.config = tomllib.loads(self.cfg.backup_config.read_text(encoding="utf-8"))
            hosts = backup_hosts(self.config)
            settings = await self.db.settings()
            await self.recover_sftp(self.config)
            run = datetime.now(ZoneInfo(settings.timezone)).strftime("%Y%m%d-%H%M%S")
            host_statuses = []
            with tempfile.TemporaryDirectory(dir=self.cfg.data_dir) as tmp:
                collected: list[tuple[str, Path]] = []
                for host in hosts:
                    raw_path = Path(tmp) / f"{host}.tar.gz"

                    async def fetch(host=host, raw_path=raw_path):
                        raw_path.unlink(missing_ok=True)
                        async with asyncio.timeout(900):
                            await collect_raw(self.config[host], raw_path)

                    try:
                        await retry(fetch, settings.attempts)
                        collected.append((host, raw_path))
                        host_statuses.append("✅ " + host)
                    except Exception as exc:  # noqa: BLE001 - isolate each host
                        host_statuses.append(f"⚠️ {host} ({type(exc).__name__})")

                if collected:
                    all_ok = len(collected) == len(hosts)
                    zip_pw = str(self.config.get("zip_password") or "").strip()
                    if zip_pw:
                        bundle_path = Path(tmp) / f"sally-vpn-{run}.zip"
                        await asyncio.to_thread(bundle_hosts_zip, collected, bundle_path, zip_pw)
                    else:
                        bundle_path = Path(tmp) / f"sally-vpn-{run}.tar.gz.age"
                        await asyncio.to_thread(
                            bundle_hosts, collected, bundle_path, self.config["recipient"]
                        )
                    delivery_status = await self.deliver(
                        run, "fleet", bundle_path, settings.attempts, allow_rotate=all_ok
                    )
                    if not all_ok:
                        delivery_status += " · ротация пропущена (неполный сбор)"
                else:
                    delivery_status = "⚠️ ни один сервер не собран"

            summary = (
                f"📦 sally-vpn-{run}\n"
                f"Серверы: {' · '.join(host_statuses)}\n"
                f"Хранилища: {delivery_status}"
            )
            self.last_run = run
            self.last_report = summary
            async with self.db.write() as c:
                await audit(c, "backup.manual" if manual else "backup.scheduled")
            menu_kb = InlineKeyboardMarkup(
                inline_keyboard=[[InlineKeyboardButton(text="🏠 Главное меню", callback_data="home")]]
            )
            await self.bot.send_message(self.cfg.owner_id, summary, reply_markup=menu_kb)
            return True

    def start_background(self, manual=True) -> bool:
        if self.running or not self.cfg.backup_config:
            return False

        async def _runner():
            try:
                await self.run(manual=manual)
            except Exception as exc:  # noqa: BLE001 - report error type only
                log.warning("Background backup failed: %s", type(exc).__name__)
                try:
                    await self.bot.send_message(
                        self.cfg.owner_id, "⚠️ Backup • " + type(exc).__name__
                    )
                except Exception as notify_exc:  # noqa: BLE001
                    log.warning("Backup alert failed: %s", type(notify_exc).__name__)

        self.task = asyncio.create_task(_runner())
        return True
