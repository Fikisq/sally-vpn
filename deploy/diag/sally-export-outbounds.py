#!/usr/bin/env python3
"""Export sanitized Xray outbounds (no inbounds, no REALITY keys, no clients) for the diag worker."""

from __future__ import annotations

import json
import os
import sys
import tempfile
import time
from pathlib import Path

ALLOWED_EXACT = frozenset({"direct", "warp-masque"})
ALLOWED_PREFIXES = ("relay", "sub2-", "bybit")


def _load_config(src: Path, *, attempts: int = 3, delay: float = 0.3) -> dict:
    """Retry briefly if systemd PathModified triggers mid-write on config.json."""
    for attempt in range(attempts):
        try:
            return json.loads(src.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            if attempt + 1 == attempts:
                raise
            time.sleep(delay)
    raise RuntimeError("unreachable")


def export_outbounds(src: Path, dst: Path, *, uid: int | None = None, gid: int | None = None) -> int:
    full = _load_config(src)
    outbounds: list[dict] = []
    seen: set[str] = set()
    for ob in full.get("outbounds") or []:
        if not isinstance(ob, dict):
            continue
        tag = str(ob.get("tag") or "").strip()
        if not tag or tag in seen:
            continue
        low = tag.lower()
        if low in ALLOWED_EXACT or low.startswith(ALLOWED_PREFIXES):
            outbounds.append(ob)
            seen.add(tag)
    if "direct" not in seen:
        outbounds.insert(0, {"tag": "direct", "protocol": "freedom", "settings": {}})

    dst.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps({"outbounds": outbounds}, ensure_ascii=False, indent=2) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=".outbounds.", dir=str(dst.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(payload)
        os.chmod(tmp_path, 0o440)
        if uid is not None and gid is not None and hasattr(os, "chown"):
            os.chown(tmp_path, uid, gid)
        os.replace(tmp_path, dst)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise
    return len(outbounds)


def main() -> int:
    if len(sys.argv) < 3:
        print("Usage: sally-export-outbounds.py <src_config.json> <dst_outbounds.json> [uid] [gid]", file=sys.stderr)
        return 2
    src = Path(sys.argv[1])
    dst = Path(sys.argv[2])
    uid = int(sys.argv[3]) if len(sys.argv) > 3 else None
    gid = int(sys.argv[4]) if len(sys.argv) > 4 else None
    count = export_outbounds(src, dst, uid=uid, gid=gid)
    print(f"Exported {count} sanitized outbound(s) to {dst}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
