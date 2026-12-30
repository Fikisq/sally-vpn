"""Build sally-panel.tgz and sally-panel.json from verified stock 3x-ui 3.13.0 and patched x-ui binary."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import tarfile
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import guest


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def build_sally_panel(
    stock_archive: Path,
    binary: Path,
    out_dir: Path,
    version: str = "3.13.0-sally.1",
    *,
    expected_stock_sha: str = guest.ARCHIVE_SHA,
) -> tuple[Path, Path, str]:
    if not stock_archive.is_file():
        raise FileNotFoundError(f"Stock archive not found: {stock_archive}")
    if not binary.is_file():
        raise FileNotFoundError(f"Patched x-ui binary not found: {binary}")
    if expected_stock_sha and sha256_file(stock_archive) != expected_stock_sha:
        raise ValueError("Stock panel.tgz SHA-256 mismatch")

    out_dir.mkdir(parents=True, exist_ok=True)
    archive_out = out_dir / "sally-panel.tgz"
    meta_out = out_dir / "sally-panel.json"

    binary_bytes = binary.read_bytes()
    replaced = False
    fd, tmp_name = tempfile.mkstemp(dir=out_dir, prefix=".sally-panel-", suffix=".tgz")
    os.close(fd)
    tmp_path = Path(tmp_name)
    try:
        with (
            tarfile.open(stock_archive, "r:gz") as src,
            tarfile.open(tmp_path, "w:gz", compresslevel=6) as dst,
        ):
            for member in src.getmembers():
                norm = member.name.lstrip("./")
                if norm == "x-ui/x-ui":
                    info = tarfile.TarInfo(name=member.name)
                    info.size = len(binary_bytes)
                    info.mode = 0o755
                    info.uid = 0
                    info.gid = 0
                    info.uname = "root"
                    info.gname = "root"
                    info.mtime = int(binary.stat().st_mtime)
                    with binary.open("rb") as bfh:
                        dst.addfile(info, bfh)
                    replaced = True
                elif member.isfile():
                    extracted = src.extractfile(member)
                    dst.addfile(member, extracted)
                else:
                    dst.addfile(member)
        if not replaced:
            raise ValueError("Stock archive did not contain x-ui/x-ui")
        archive_sha = sha256_file(tmp_path)
        os.replace(tmp_path, archive_out)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise

    meta_out.write_text(
        json.dumps({"version": version, "sha256": archive_sha}, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    return archive_out, meta_out, archive_sha


def main() -> int:
    parser = argparse.ArgumentParser(description="Package Sally modified 3x-ui archive + manifest")
    parser.add_argument("--stock", required=True, type=Path, help="Path to stock panel.tgz")
    parser.add_argument("--binary", required=True, type=Path, help="Path to patched Linux x-ui binary")
    parser.add_argument("--out", required=True, type=Path, help="Output directory (e.g. .cache)")
    parser.add_argument("--version", default="3.13.0-sally.1", help="Sally Panel version string")
    args = parser.parse_args()
    archive_out, meta_out, digest = build_sally_panel(
        args.stock, args.binary, args.out, args.version
    )
    print(f"Built {archive_out} ({digest}) and {meta_out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
