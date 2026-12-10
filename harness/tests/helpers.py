from __future__ import annotations

import os
import struct
import subprocess
import tempfile
from pathlib import Path

EVENT = struct.Struct("<IBBHIIIIHHIHHIHHI")
HEADER = struct.Struct("<4sHHII")


def build_dir() -> Path:
    explicit = os.environ.get("RG_HARNESS_BUILD")
    if explicit:
        return Path(explicit)
    base = os.environ.get("RG_BUILD") or os.path.join(tempfile.gettempdir(), "rgbuild")
    return Path(base) / "harness"


def exe(name: str) -> str:
    path = build_dir() / name
    if not path.is_file():
        raise RuntimeError(f"missing {path}; build harness first")
    return str(path)


def event(
    t_ms: int = 0,
    kind: int = 1,
    src: int = 8,
    flags: int = 0,
    dir_hash: int = 0,
    name_hash: int = 0,
    stem_hash: int = 0,
    ext_hash: int = 0,
    ext_id: int = 0,
    ext2_id: int = 0,
    size: int = 0,
    ent_head: int = 0xFFFF,
    ent_max: int = 0xFFFF,
    pid: int = 0,
    aux: int = 0,
    seq: int = 0,
    rsv: int = 0,
) -> bytes:
    return EVENT.pack(
        t_ms, kind, src, flags, dir_hash, name_hash, stem_hash, ext_hash,
        ext_id, ext2_id, size, ent_head, ent_max, pid, aux, seq, rsv,
    )


def header() -> bytes:
    return HEADER.pack(b"RGL1", 1, 48, 0, 0)


def write_rgl(path: Path, records: list[bytes]) -> None:
    path.write_bytes(header() + b"".join(records))


def read_rgl(path: Path) -> tuple[dict[str, int], list[dict[str, int]]]:
    raw = path.read_bytes()
    magic, version, recsize, rsv0, rsv1 = HEADER.unpack(raw[: HEADER.size])
    assert magic == b"RGL1"
    assert version == 1
    assert recsize == 48
    assert rsv0 == 0 and rsv1 == 0
    assert (len(raw) - HEADER.size) % EVENT.size == 0
    records: list[dict[str, int]] = []
    names = (
        "t_ms kind src flags dir_hash name_hash stem_hash ext_hash ext_id "
        "ext2_id size ent_head ent_max pid aux seq rsv"
    ).split()
    for off in range(HEADER.size, len(raw), EVENT.size):
        values = EVENT.unpack(raw[off : off + EVENT.size])
        records.append(dict(zip(names, values)))
    return {"version": version, "recsize": recsize}, records


def fnv1a(data: bytes) -> int:
    h = 2166136261
    for b in data:
        if 0x41 <= b <= 0x5A:
            b += 0x20
        if b == 0x2F:
            b = 0x5C
        h = ((h ^ b) * 16777619) & 0xFFFFFFFF
    return h


def run(name: str, *args: object, timeout: float = 20) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [exe(name), *[str(a) for a in args]],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=timeout,
    )
