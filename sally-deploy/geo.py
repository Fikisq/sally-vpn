"""Offline IPv4 lookup in the local Xray GeoIPList protobuf."""

import ipaddress
import json
import tarfile
from functools import lru_cache
from pathlib import Path

DATABASE = Path("/usr/local/x-ui/bin/geoip.dat")
COUNTRIES = json.loads(
    (Path(__file__).parent / "assets/countries.json").read_text(encoding="utf-8")
)


def fields(data):
    i = 0

    def number():
        nonlocal i
        n = 0
        for shift in range(0, 70, 7):
            b = data[i]
            i += 1
            n |= (b & 127) << shift
            if b < 128:
                return n
        raise ValueError("Invalid varint")

    while i < len(data):
        tag = number()
        wire = tag & 7
        if wire == 0:
            value = number()
        elif wire in (1, 2, 5):
            size = number() if wire == 2 else (8 if wire == 1 else 4)
            if i + size > len(data):
                raise ValueError("Invalid field")
            value = data[i : i + size]
            i += size
        else:
            raise ValueError("Invalid wire type")
        yield tag >> 3, value


@lru_cache(maxsize=1)
def countries(path, mtime):
    result = {}
    if path.suffix == ".tgz":
        with tarfile.open(path, "r:gz") as archive:
            item = next(
                (
                    x
                    for x in archive
                    if x.name.lstrip("./") == "x-ui/bin/geoip.dat"
                    and x.isfile()
                    and x.size <= 64 * 1024 * 1024
                ),
                None,
            )
            if not item:
                return {}
            data = archive.extractfile(item).read()
    else:
        data = path.read_bytes()
    for tag, group in fields(memoryview(data)):
        if tag != 1:
            continue
        code = None
        for field, val in fields(group):
            if field == 1:
                code = bytes(val).decode("ascii").upper()
                if code not in COUNTRIES:
                    break
            elif field == 2 and code:
                entry = dict(fields(val))
                raw = entry.get(1, b"")
                bits = entry.get(2, 0)
                if len(raw) == 4 and 0 < bits <= 32:
                    result.setdefault(bits, {})[int.from_bytes(raw, "big") >> (32 - bits)] = code
    return result


def detect(address, fallback, path=DATABASE):
    ip = ipaddress.IPv4Address(address)
    if not ip.is_global or ip.is_multicast:
        return fallback
    try:
        if path == DATABASE and not path.exists():
            path = Path("/var/cache/sally-deploy/panel.tgz")
        table = countries(path, path.stat().st_mtime_ns)
        for bits in sorted(table, reverse=True):
            code = table[bits].get(int(ip) >> (32 - bits))
            if code:
                return "".join(chr(ord(x) + 127397) for x in code) + " " + COUNTRIES[code]
    except (OSError, ValueError, TypeError, IndexError, tarfile.TarError):
        pass
    return fallback
