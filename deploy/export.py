"""Read a root-controlled manifest and stream a consistent gzip tar over SSH."""

import gzip
import os
import sqlite3
import sys
import tarfile
import tempfile
import time
from pathlib import Path

try:
    import grp
    import pwd
except ImportError:  # Windows local test environment
    grp = None
    pwd = None

SKIP_DIR_NAMES = {"__pycache__", ".cache", "cache", "tmp", ".tmp", "logs", "log"}
SKIP_SUFFIXES = {".log", ".tmp", ".lock", ".bak", ".mp4", ".mkv", ".avi", ".webm", ".pyc", ".pyo"}
SQLITE_BACKUP_TIMEOUT = 30.0


def _apply_meta(info: tarfile.TarInfo, src: Path) -> tarfile.TarInfo:
    st = src.stat()
    info.mode = st.st_mode & 0o7777
    info.uid = st.st_uid
    info.gid = st.st_gid
    info.mtime = int(st.st_mtime)
    if pwd is not None:
        try:
            info.uname = pwd.getpwuid(st.st_uid).pw_name
        except KeyError:
            info.uname = ""
    if grp is not None:
        try:
            info.gname = grp.getgrgid(st.st_gid).gr_name
        except KeyError:
            info.gname = ""
    return info


def _arcname(path: Path) -> str:
    return path.relative_to(path.anchor).as_posix()


def _should_skip_file(path: Path) -> bool:
    name = path.name.lower()
    if name.startswith(".") and name.endswith(".lock"):
        return True
    return path.suffix.lower() in SKIP_SUFFIXES


def _add_file(tar: tarfile.TarFile, raw_path: Path, seen: set[Path]):
    resolved = raw_path.resolve(strict=True)
    if not resolved.is_file():
        raise ValueError(f"Expected regular file: {raw_path}")
    if raw_path in seen:
        raise ValueError(f"Duplicate manifest entry: {raw_path}")
    seen.add(raw_path)
    info = tar.gettarinfo(str(resolved), arcname=_arcname(raw_path))
    _apply_meta(info, resolved)
    with resolved.open("rb") as fh:
        tar.addfile(info, fh)


def _walk_error(error):
    raise error


def export(manifest: Path, stream, *, sqlite_timeout: float = SQLITE_BACKUP_TIMEOUT):
    with (
        tempfile.TemporaryDirectory() as work,
        gzip.GzipFile(fileobj=stream, mode="wb", compresslevel=2) as gz,
        tarfile.open(fileobj=gz, mode="w|") as tar,
    ):
        seen: set[Path] = set()
        snap_index = 0
        for line in manifest.read_text(encoding="utf-8").splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            parts = stripped.split(maxsplit=1)
            if len(parts) != 2:
                raise ValueError("Invalid manifest entry")
            kind, raw = parts
            raw_path = Path(raw)
            if not raw_path.is_absolute() or raw_path.parent == raw_path:
                raise ValueError("Invalid manifest entry")

            if kind == "optional_file":
                if not raw_path.exists():
                    continue
                _add_file(tar, raw_path, seen)
            elif kind == "file":
                _add_file(tar, raw_path, seen)
            elif kind == "sqlite":
                resolved = raw_path.resolve(strict=True)
                if not resolved.is_file() or raw_path in seen:
                    raise ValueError("Invalid sqlite entry")
                seen.add(raw_path)
                snap_index += 1
                target = Path(work) / f"snap-{snap_index}.db"
                deadline = time.monotonic() + sqlite_timeout

                def _check_deadline(_status, _remaining, _total, *, _deadline=deadline):
                    if time.monotonic() > _deadline:
                        raise TimeoutError("SQLite backup timed out")

                src = sqlite3.connect(
                    resolved.as_uri() + "?mode=ro", uri=True, timeout=sqlite_timeout
                )
                dest = sqlite3.connect(target, timeout=sqlite_timeout)
                try:
                    src.backup(dest, pages=64, progress=_check_deadline, sleep=0.1)
                    if dest.execute("PRAGMA quick_check").fetchone() != ("ok",):
                        raise ValueError("SQLite integrity check failed")
                finally:
                    dest.close()
                    src.close()
                info = tar.gettarinfo(str(target), arcname=_arcname(raw_path))
                _apply_meta(info, resolved)
                with target.open("rb") as fh:
                    tar.addfile(info, fh)
            elif kind in {"dir", "tree"}:
                complete = kind == "tree"
                resolved_dir = raw_path.resolve(strict=True)
                if not resolved_dir.is_dir():
                    raise ValueError(f"Expected directory: {raw_path}")
                for root_str, dirnames, filenames in os.walk(resolved_dir, onerror=_walk_error):
                    root_path = Path(root_str)
                    logical_dir = raw_path / root_path.relative_to(resolved_dir)
                    if logical_dir in seen:
                        dirnames.clear()
                        continue
                    if complete:
                        if any((root_path / d).is_symlink() for d in dirnames):
                            raise ValueError(f"Unexpected directory symlink in {logical_dir}")
                        tar.addfile(tar.gettarinfo(root_str, arcname=_arcname(logical_dir)))
                        seen.add(logical_dir)
                        dirnames.sort()
                    else:
                        dirnames[:] = sorted(d for d in dirnames if d.lower() not in SKIP_DIR_NAMES)
                    for fname in sorted(filenames):
                        fpath = root_path / fname
                        if complete and (fpath.is_symlink() or not fpath.is_file()):
                            raise ValueError(f"Expected regular file: {fpath}")
                        if not complete and _should_skip_file(fpath):
                            continue
                        rel = fpath.relative_to(resolved_dir)
                        logical = raw_path / rel
                        if logical in seen:
                            continue
                        try:
                            resolved_file = fpath.resolve(strict=True)
                        except OSError:
                            if complete:
                                raise
                            continue
                        if resolved_file.is_file():
                            _add_file(tar, logical, seen)
            else:
                raise ValueError("Expected file, optional_file, dir, tree, or sqlite")

        if not seen:
            raise ValueError("Empty manifest")


if __name__ == "__main__":
    export(Path("/etc/personal-bot-backup.list"), sys.stdout.buffer)
