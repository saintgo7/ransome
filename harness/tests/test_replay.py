from __future__ import annotations

import struct
import zlib
from pathlib import Path

from helpers import event, header, run, write_rgl  # type: ignore


def tiny_model() -> bytes:
    body = struct.pack(
        "<4sHHHHIi", b"RGT1", 1, 40, 1, 0, 1, 0
    ) + struct.pack("<HH", 0, 0) + struct.pack("<HHHH i", 0xFFFF, 0, 0, 0, 0)
    return body + struct.pack("<I", zlib.crc32(body) & 0xFFFFFFFF)

GOLDEN = Path(__file__).resolve().parent / "golden"


def test_golden_replay() -> None:
    p = run("rgreplay", GOLDEN / "basic.rgl")
    assert p.returncode == 0, p.stderr
    assert p.stdout == (GOLDEN / "basic.out").read_text(encoding="utf-8")


def test_golden_truth_loss() -> None:
    p = run(
        "rgreplay", GOLDEN / "basic.rgl",
        "--truth", GOLDEN / "basic.truth", "--epoch-wall", "1700000000000",
    )
    assert p.returncode == 0, p.stderr
    assert p.stdout == (GOLDEN / "basic_truth.out").read_text(encoding="utf-8")


def test_wrong_magic(tmp_path: Path) -> None:
    f = tmp_path / "bad.rgl"
    f.write_bytes(b"NOPE" + header()[4:])
    p = run("rgreplay", f)
    assert p.returncode == 2
    assert "bad magic" in p.stderr


def test_truncated_header(tmp_path: Path) -> None:
    f = tmp_path / "short.rgl"
    f.write_bytes(header()[:9])
    p = run("rgreplay", f)
    assert p.returncode == 2
    assert "truncated header" in p.stderr


def test_truncated_record(tmp_path: Path) -> None:
    f = tmp_path / "short.rgl"
    f.write_bytes(header() + event(t_ms=1, kind=2) + b"\x00" * 10)
    p = run("rgreplay", f)
    assert p.returncode == 2
    assert "record 2" in p.stderr
    assert "truncated" in p.stderr


def test_invalid_record_reports_number(tmp_path: Path) -> None:
    f = tmp_path / "bad.rgl"
    write_rgl(f, [event(t_ms=1, kind=2), event(t_ms=2, kind=13)])
    p = run("rgreplay", f)
    assert p.returncode == 2
    assert "record 2" in p.stderr


def test_reserved_record_byte_rejected(tmp_path: Path) -> None:
    f = tmp_path / "bad.rgl"
    write_rgl(f, [event(t_ms=1, kind=2, rsv=1)])
    p = run("rgreplay", f)
    assert p.returncode == 2
    assert "record 1" in p.stderr


def test_truth_requires_epoch() -> None:
    p = run("rgreplay", GOLDEN / "basic.rgl", "--truth", GOLDEN / "basic.truth")
    assert p.returncode == 2


def test_missing_file() -> None:
    p = run("rgreplay", "/no/such/file.rgl")
    assert p.returncode == 2


def test_model_accepted_and_checked(tmp_path: Path) -> None:
    rgl = tmp_path / "a.rgl"
    write_rgl(rgl, [event(t_ms=1, kind=2)])
    model = tmp_path / "model.rgt"
    model.write_bytes(tiny_model())
    p = run("rgreplay", rgl, "--model", model)
    assert p.returncode == 0, p.stderr

    bad = bytearray(tiny_model())
    bad[-1] ^= 0xFF
    model.write_bytes(bytes(bad))
    p = run("rgreplay", rgl, "--model", model)
    assert p.returncode == 2
    assert "model" in p.stderr
