from __future__ import annotations

import os
import subprocess
import time
from pathlib import Path

from helpers import exe, fnv1a, read_rgl  # type: ignore


def start_rec(tmp_path: Path, root: Path, *args: str, seconds: int = 2) -> tuple[subprocess.Popen[str], Path]:
    out = tmp_path / "out.rgl"
    p = subprocess.Popen(
        [exe("rgrec"), str(out), str(seconds), str(root), *args],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    time.sleep(0.4)
    return p, out


def finish(p: subprocess.Popen[str], out: Path) -> list[dict[str, int]]:
    try:
        _stdout, stderr = p.communicate(timeout=15)
    except subprocess.TimeoutExpired:
        p.kill()
        _stdout, stderr = p.communicate()
        raise AssertionError(f"rgrec did not stop: {stderr}")
    assert p.returncode == 0, stderr
    return read_rgl(out)[1]


def by_name(records: list[dict[str, int]], name: str) -> list[dict[str, int]]:
    h = fnv1a(name.encode("utf-8"))
    return [r for r in records if r["name_hash"] == h]


def test_assume_old_rename(tmp_path: Path) -> None:
    root = tmp_path / "root"
    root.mkdir()
    (root / "old.txt").write_text("old data", encoding="utf-8")
    p, out = start_rec(tmp_path, root, "--assume-old", str(root))
    os.rename(root / "old.txt", root / "new.txt")
    records = finish(p, out)

    ren = [r for r in by_name(records, "new.txt") if r["kind"] == 4]
    assert len(ren) == 1, records
    assert ren[0]["src"] == 8
    assert ren[0]["flags"] & 0x10, hex(ren[0]["flags"])  # PREEXIST
    assert ren[0]["ext_id"] == 20
    assert ren[0]["ext2_id"] == 20


def test_canary_bad(tmp_path: Path) -> None:
    root = tmp_path / "root"
    root.mkdir()
    bait = root / "bait.txt"
    bait.write_text("original", encoding="utf-8")
    p, out = start_rec(tmp_path, root, "--canary", str(bait))
    with bait.open("a", encoding="utf-8") as f:
        f.write("x")
    records = finish(p, out)

    mod = [r for r in by_name(records, "bait.txt") if r["kind"] == 2]
    assert mod, records
    flags = mod[-1]["flags"]
    assert flags & 0x20, hex(flags)  # CANARY
    assert flags & 0x1000, hex(flags)  # CANARY_BAD


def test_zip_tail_check(tmp_path: Path) -> None:
    root = tmp_path / "root"
    root.mkdir()
    p, out = start_rec(tmp_path, root)
    (root / "bad.docx").write_bytes(b"PK\x03\x04" + b"\x00" * 100)
    (root / "good.docx").write_bytes(
        b"PK\x03\x04" + b"\x00" * 100 + b"PK\x05\x06" + b"\x00" * 18
    )
    records = finish(p, out)

    bad = [r for r in by_name(records, "bad.docx") if r["kind"] == 1]
    good = [r for r in by_name(records, "good.docx") if r["kind"] == 1]
    assert bad and good, records
    assert bad[0]["flags"] & 0x04, hex(bad[0]["flags"])  # MAGIC_OK
    assert bad[0]["flags"] & 0x100, hex(bad[0]["flags"])  # TAIL_BAD
    assert good[0]["flags"] & 0x04, hex(good[0]["flags"])
    assert not good[0]["flags"] & 0x100, hex(good[0]["flags"])


def test_new_subdir_is_watched(tmp_path: Path) -> None:
    root = tmp_path / "root"
    root.mkdir()
    p, out = start_rec(tmp_path, root)
    sub = root / "새 폴더"
    sub.mkdir()
    (sub / "file.txt").write_text("data", encoding="utf-8")
    records = finish(p, out)

    made = [r for r in by_name(records, "file.txt") if r["kind"] == 1]
    assert made, records
    assert made[0]["flags"] & 0x01  # SAMPLED


def test_large_file_segment_entropy(tmp_path: Path) -> None:
    root = tmp_path / "root"
    root.mkdir()
    p, out = start_rec(tmp_path, root)
    body = bytes(range(256)) * 400  # 102400 bytes, 엔트로피 8
    (root / "big.bin").write_bytes(b"\x00" * 8192 + body)
    records = finish(p, out)

    made = [r for r in by_name(records, "big.bin") if r["kind"] == 1]
    assert made, records
    assert made[0]["ent_head"] == 0, made[0]
    assert made[0]["ent_max"] > 0, made[0]


def test_note_score_and_delete_double_ext(tmp_path: Path) -> None:
    root = tmp_path / "root"
    root.mkdir()
    p, out = start_rec(tmp_path, root)
    (root / "readme.txt").write_text(
        "Your files are encrypted. Send bitcoin to our wallet. "
        "Contact us at x.onion within 72 hours.",
        encoding="utf-8",
    )
    (root / "a.hwp.locked").write_text("locked", encoding="utf-8")
    time.sleep(0.5)
    (root / "a.hwp.locked").unlink()
    records = finish(p, out)

    note = [r for r in by_name(records, "readme.txt") if r["kind"] == 1]
    assert note, records
    assert note[0]["flags"] & 0x800, hex(note[0]["flags"])  # SMALLTEXT
    assert note[0]["aux"] > 0

    deleted = [r for r in by_name(records, "a.hwp.locked") if r["kind"] == 3]
    assert deleted, records
    assert deleted[0]["flags"] & 0x08, hex(deleted[0]["flags"])  # DOUBLE_EXT
    assert deleted[0]["flags"] & 0x40, hex(deleted[0]["flags"])  # DOC


def test_rapid_writes_coalesce(tmp_path: Path) -> None:
    root = tmp_path / "root"
    root.mkdir()
    p, out = start_rec(tmp_path, root)
    target = root / "many.txt"
    for i in range(10):
        with target.open("a", encoding="utf-8") as f:
            f.write(f"line {i}\n")
        time.sleep(0.02)
    records = finish(p, out)

    made = [r for r in by_name(records, "many.txt") if r["kind"] == 1]
    assert len(made) == 1, records
    assert not [r for r in by_name(records, "many.txt") if r["kind"] == 2]
