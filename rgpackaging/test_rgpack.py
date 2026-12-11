from __future__ import annotations

import hashlib
import os
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import time
import warnings
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest  # type: ignore[reportMissingImports]

from rgpackaging import rgpack

ROOT = Path(__file__).resolve().parent.parent
PACK = ROOT / "tools" / "pack.py"
KEYS = [
    "site_name", "contact_name", "contact_phone", "lang", "watch_roots",
    "exclude", "lan_enable", "lan_port", "lan_dest", "site_key", "console",
    "canary", "stop_action", "order", "no_poweroff",
    "pin_hash", "record_only", "preexist_sec", "known_magic",
]


@dataclass(frozen=True)
class KeyInfo:
    folder: Path
    key: Path
    pubs: Path
    agent: Path
    public_hex: str


@dataclass(frozen=True)
class Bundle:
    out: Path
    root: Path
    zip_path: Path
    iso_path: Path
    version: int


def _run(*args: object) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(PACK), *map(str, args)],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )


def _verify(path: Path, pubs: Path, *extra: object) -> subprocess.CompletedProcess[str]:
    return _run("verify", path, "--pubkeys", pubs, *extra)


def _make_key(folder: Path, name: str = "k") -> tuple[Path, str]:
    key = folder / f"{name}.pem"
    subprocess.run(
        ["openssl", "genpkey", "-algorithm", "ed25519", "-out", str(key)],
        check=True,
        capture_output=True,
    )
    der = subprocess.run(
        ["openssl", "pkey", "-in", str(key), "-pubout", "-outform", "DER"],
        check=True,
        capture_output=True,
    ).stdout
    return key, der[-32:].hex()


@pytest.fixture(scope="module")
def key_info(tmp_path_factory: Any) -> KeyInfo:
    folder = tmp_path_factory.mktemp("key")
    key, public_hex = _make_key(folder)
    pubs = folder / "pub.txt"
    pubs.write_text(f"DEV {public_hex}\nREL {'00' * 32}\n", encoding="utf-8")
    agent = folder / "agent.exe"
    agent.write_bytes(b"MZ" + bytes(range(256)) * 20)
    return KeyInfo(folder, key, pubs, agent, public_hex)


@pytest.fixture(scope="module")
def bundle(key_info: KeyInfo, tmp_path_factory: Any) -> Bundle:
    out = tmp_path_factory.mktemp("bundle") / "출력 폴더 🙂"
    result = _run(
        "build", key_info.agent, out,
        "--version", 7, "--key", key_info.key, "--pubkeys", key_info.pubs,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    return Bundle(out, out / "RANSOME", out / "ransome-usb-7.zip", out / "ransome-7.iso", 7)


def _copy_root(bundle: Bundle, folder: Path, name: str = "copy") -> Path:
    target = folder / name
    shutil.copytree(bundle.root, target)
    return target


def _sign_manifest(folder: Path, key: Path, text: str) -> None:
    manifest = folder / "MANIFEST.txt"
    manifest.write_bytes(text.encode("utf-8"))
    subprocess.run(
        [
            "openssl", "pkeyutl", "-sign", "-rawin", "-inkey", str(key),
            "-in", str(manifest), "-out", str(folder / "MANIFEST.sig"),
        ],
        check=True,
        capture_output=True,
    )


def _entry_line(folder: Path, rel: str) -> str:
    data = (folder / rel).read_bytes()
    return f"{hashlib.sha256(data).hexdigest()} {len(data)} {rel}"


def _resign_tree(folder: Path, key: Path, version: int = 7, kind: str = "DEV") -> None:
    found: list[tuple[str, str]] = []
    for path in folder.rglob("*"):
        if path.is_file() and path.name not in ("MANIFEST.txt", "MANIFEST.sig"):
            rel = path.relative_to(folder).as_posix()
            found.append((rel, _entry_line(folder, rel)))
    found.sort()
    text = f"RGB1 version {version} key {kind}\n" + "".join(line + "\n" for _, line in found)
    _sign_manifest(folder, key, text)


def _verify_signature(manifest: Path, sig: Path, public_hex: str, folder: Path) -> bool:
    der = folder / "pub.der"
    der.write_bytes(bytes.fromhex("302a300506032b6570032100") + bytes.fromhex(public_hex))
    result = subprocess.run(
        [
            "openssl", "pkeyutl", "-verify", "-rawin", "-pubin", "-keyform", "DER",
            "-inkey", str(der), "-in", str(manifest), "-sigfile", str(sig),
        ],
        capture_output=True,
        check=False,
    )
    return result.returncode == 0


def test_build_layout_and_templates(bundle: Bundle, key_info: KeyInfo) -> None:
    root = bundle.root
    expected = [
        "rgagent.exe", "rg.ini", "START.bat", "CHECK.bat", "INSTALL.bat", "UNINSTALL.bat", "LICENSES.txt", "MANIFEST.txt", "MANIFEST.sig",
        "guide/guide.html", "guide/print.html", "README.txt",
    ]
    for rel in expected:
        assert (root / rel).is_file(), rel
    assert (bundle.out / "autorun.inf").is_dir()
    assert (bundle.out / "autorun.inf" / "KEEP.TXT").is_file()
    assert bundle.zip_path.is_file()
    assert bundle.iso_path.is_file()

    bat = (root / "START.bat").read_bytes()
    assert all(byte < 128 for byte in bat)
    assert b"\r\n" in bat
    assert b"\n" not in bat.replace(b"\r\n", b"")
    text = bat.decode("ascii")
    assert "rgagent.exe --portable" in text
    assert "reg query" in text
    assert "Personal" in text and "Desktop" in text
    assert "%USERPROFILE%" in text

    ini = (root / "rg.ini").read_text(encoding="utf-8-sig")
    assert "[ransome]" in ini
    lines = ini.splitlines()
    # 자동 멈춤은 설치할 때 묻는다. 살아 있는 줄이 있으면 묻지 않으므로 틀에는 주석으로만 둔다
    assert ";auto_stop_sec=60" in lines
    assert not any(line.strip().startswith("auto_stop_sec") for line in lines)
    for key in KEYS:
        index = next(i for i, line in enumerate(lines) if line.startswith(key + "="))
        assert any("가" <= ch <= "힣" for ch in lines[index - 1]), key
    values = dict(
        line.split("=", 1) for line in lines if line and not line.startswith((";", "["))
    )
    assert values["contact_name"] == ""
    assert values["contact_phone"] == ""
    assert values["lan_enable"] == "0"

    readme = (root / "README.txt").read_bytes()
    assert readme.startswith(b"\xef\xbb\xbf")
    body = readme.decode("utf-8-sig")
    assert body.index("랜섬웨어") < body.index("What it does")
    assert "START.bat" in body
    assert "INSTALL.bat" in body
    assert "USB" in body and "CD" in body
    assert "does not stop ransomware by itself" in body
    for level in ("0", "1", "2", "3"):
        assert level in body

    for name in ("guide.html", "print.html"):
        page = (root / "guide" / name).read_text(encoding="utf-8")
        assert "<html" in page and "</html>" in page
        assert "http://" not in page and "https://" not in page
        assert "Stop" in page and "Unplug" in page and "Call" in page

    manifest = (root / "MANIFEST.txt").read_bytes()
    assert manifest.endswith(b"\n")
    assert b"\r" not in manifest
    first, *lines = manifest.decode("utf-8").splitlines()
    assert first == "RGB1 version 7 key DEV"
    paths = [line.split(" ", 2)[2] for line in lines]
    assert paths == sorted(paths)
    assert not any("MANIFEST." in path for path in paths)
    assert len((root / "MANIFEST.sig").read_bytes()) == 64
    assert _verify_signature(root / "MANIFEST.txt", root / "MANIFEST.sig", key_info.public_hex, key_info.folder)

    key_bytes = key_info.key.read_bytes()
    for path in bundle.out.rglob("*"):
        if path.is_file():
            assert key_bytes not in path.read_bytes()


def test_verify_folder_zip_and_outer_folder(bundle: Bundle, key_info: KeyInfo) -> None:
    assert _verify(bundle.root, key_info.pubs).returncode == 0
    assert _verify(bundle.zip_path, key_info.pubs).returncode == 0
    assert _verify(bundle.out, key_info.pubs).returncode == 0


def test_manifest_entries_match_files(bundle: Bundle) -> None:
    lines = (bundle.root / "MANIFEST.txt").read_text(encoding="utf-8").splitlines()[1:]
    for line in lines:
        digest, size, rel = line.split(" ", 2)
        data = (bundle.root / rel).read_bytes()
        assert int(size) == len(data)
        assert digest == hashlib.sha256(data).hexdigest()


def test_verify_rejects_mutations(bundle: Bundle, key_info: KeyInfo, tmp_path: Path) -> None:
    flipped = _copy_root(bundle, tmp_path, "flip")
    data = bytearray((flipped / "rgagent.exe").read_bytes())
    data[100] ^= 1
    (flipped / "rgagent.exe").write_bytes(data)
    result = _verify(flipped, key_info.pubs)
    assert result.returncode == 1
    assert "해시 rgagent.exe" in result.stdout

    extra = _copy_root(bundle, tmp_path, "extra")
    (extra / "x.lnk").write_bytes(b"1")
    result = _verify(extra, key_info.pubs)
    assert result.returncode == 1
    assert "여분 x.lnk" in result.stdout

    extra_dir = _copy_root(bundle, tmp_path, "extra-dir")
    (extra_dir / "empty").mkdir()
    result = _verify(extra_dir, key_info.pubs)
    assert result.returncode == 1
    assert "여분 empty" in result.stdout

    missing = _copy_root(bundle, tmp_path, "missing")
    (missing / "README.txt").unlink()
    result = _verify(missing, key_info.pubs)
    assert result.returncode == 1
    assert "파일 README.txt" in result.stdout

    no_sig = _copy_root(bundle, tmp_path, "nosig")
    (no_sig / "MANIFEST.sig").unlink()
    result = _verify(no_sig, key_info.pubs)
    assert result.returncode == 1
    assert "서명 MANIFEST.sig" in result.stdout

    bad_sig = _copy_root(bundle, tmp_path, "badsig")
    (bad_sig / "MANIFEST.sig").write_bytes(os.urandom(64))
    result = _verify(bad_sig, key_info.pubs)
    assert result.returncode == 1
    assert "서명 MANIFEST.sig" in result.stdout

    edited = _copy_root(bundle, tmp_path, "edited")
    manifest = edited / "MANIFEST.txt"
    manifest.write_text(manifest.read_text(encoding="utf-8").replace("version 7", "version 9", 1))
    result = _verify(edited, key_info.pubs)
    assert result.returncode == 1
    assert result.stdout.splitlines() == ["서명 MANIFEST.sig"]

    linked = _copy_root(bundle, tmp_path, "linked")
    (linked / "rg.ini").unlink()
    (linked / "rg.ini").symlink_to("/etc/hostname")
    result = _verify(linked, key_info.pubs)
    assert result.returncode == 1
    assert "링크 rg.ini" in result.stdout

    root_link = tmp_path / "root-link"
    root_link.symlink_to(bundle.root, target_is_directory=True)
    result = _verify(root_link, key_info.pubs)
    assert result.returncode == 1
    assert "링크" in result.stdout


def test_signed_path_rules(bundle: Bundle, key_info: KeyInfo, tmp_path: Path) -> None:
    bad_paths = [
        "/absolute", "../escape", "a//b", "a\\b", "a:b", "a\x01b",
        "문서.txt", "MANIFEST.txt", "guide/MANIFEST.x",
    ]
    for index, bad in enumerate(bad_paths):
        folder = _copy_root(bundle, tmp_path, f"path{index}")
        _sign_manifest(folder, key_info.key, f"RGB1 version 7 key DEV\n{'0' * 64} 1 {bad}\n")
        result = _verify(folder, key_info.pubs)
        assert result.returncode == 1, bad
        assert "경로" in result.stdout, (bad, result.stdout)

    duplicate = _copy_root(bundle, tmp_path, "duplicate")
    line = _entry_line(duplicate, "README.txt")
    other = line.replace("README.txt", "readme.txt")
    _sign_manifest(duplicate, key_info.key, f"RGB1 version 7 key DEV\n{line}\n{other}\n")
    result = _verify(duplicate, key_info.pubs)
    assert result.returncode == 1
    assert "중복" in result.stdout

    unsorted = _copy_root(bundle, tmp_path, "unsorted")
    lines = [_entry_line(unsorted, "rg.ini"), _entry_line(unsorted, "README.txt")]
    _sign_manifest(unsorted, key_info.key, "RGB1 version 7 key DEV\n" + "\n".join(lines) + "\n")
    result = _verify(unsorted, key_info.pubs)
    assert result.returncode == 1
    assert "순서" in result.stdout

    spaced = _copy_root(bundle, tmp_path, "spaced")
    (spaced / "my doc.txt").write_bytes(b"space")
    _resign_tree(spaced, key_info.key)
    assert _verify(spaced, key_info.pubs).returncode == 0

    dotted = _copy_root(bundle, tmp_path, "dotted")
    _resign_tree(dotted, key_info.key)
    manifest = dotted / "MANIFEST.txt"
    text = manifest.read_text(encoding="utf-8")
    text = text.replace(" CHECK.bat\n", " ./CHECK.bat\n")
    _sign_manifest(dotted, key_info.key, text)
    assert _verify(dotted, key_info.pubs).returncode == 0


def test_first_line_and_key_kind(bundle: Bundle, key_info: KeyInfo, tmp_path: Path) -> None:
    bad_first = _copy_root(bundle, tmp_path, "first")
    _sign_manifest(bad_first, key_info.key, "RGB1 version x key DEV\n")
    result = _verify(bad_first, key_info.pubs)
    assert result.returncode == 1
    assert "첫줄" in result.stdout

    rel = _copy_root(bundle, tmp_path, "rel")
    _sign_manifest(rel, key_info.key, "RGB1 version 7 key REL\n")
    result = _verify(rel, key_info.pubs)
    assert result.returncode == 1
    assert result.stdout.strip() != ""


def test_installed_version(bundle: Bundle, key_info: KeyInfo) -> None:
    assert _verify(bundle.root, key_info.pubs, "--installed", 6).returncode == 0
    assert _verify(bundle.root, key_info.pubs, "--installed", 7).returncode == 0
    result = _verify(bundle.root, key_info.pubs, "--installed", 8)
    assert result.returncode == 1
    assert "판 MANIFEST.txt" in result.stdout


def test_build_key_mismatch_and_rollback(key_info: KeyInfo, tmp_path: Path) -> None:
    other_key, _ = _make_key(tmp_path, "other")
    out = tmp_path / "out"
    (out / "RANSOME").mkdir(parents=True)
    (out / "RANSOME" / "old.txt").write_text("old", encoding="utf-8")
    (out / "keep.txt").write_text("keep", encoding="utf-8")
    result = _run(
        "build", key_info.agent, out, "--version", 7,
        "--key", other_key, "--pubkeys", key_info.pubs,
    )
    assert result.returncode == 1
    assert (out / "RANSOME" / "old.txt").read_text(encoding="utf-8") == "old"
    assert (out / "keep.txt").read_text(encoding="utf-8") == "keep"
    assert not (out / "ransome-usb-7.zip").exists()
    assert not (out / "ransome-7.iso").exists()

    rel_out = tmp_path / "rel-out"
    result = _run(
        "build", key_info.agent, rel_out, "--version", 7,
        "--key", key_info.key, "--pubkeys", key_info.pubs, "--kind", "REL",
    )
    assert result.returncode == 1
    assert not rel_out.exists()

    missing_agent = _run(
        "build", tmp_path / "none.exe", tmp_path / "none-out",
        "--version", 7, "--key", key_info.key, "--pubkeys", key_info.pubs,
    )
    assert missing_agent.returncode == 1


def test_build_custom_guides(key_info: KeyInfo, tmp_path: Path) -> None:
    guide = tmp_path / "g.html"
    print_page = tmp_path / "p.html"
    guide.write_text("<html><body>custom guide</body></html>", encoding="utf-8")
    print_page.write_text("<html><body>custom print</body></html>", encoding="utf-8")
    out = tmp_path / "custom"
    result = _run(
        "build", key_info.agent, out, "--version", 2,
        "--key", key_info.key, "--pubkeys", key_info.pubs,
        "--guide", guide, "--print", print_page,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert (out / "RANSOME" / "guide" / "guide.html").read_text(encoding="utf-8") == guide.read_text(encoding="utf-8")
    assert (out / "RANSOME" / "guide" / "print.html").read_text(encoding="utf-8") == print_page.read_text(encoding="utf-8")
    assert _verify(out / "RANSOME", key_info.pubs).returncode == 0


def test_reproducible_zip_and_iso(key_info: KeyInfo, tmp_path: Path, monkeypatch: Any) -> None:
    monkeypatch.setenv("SOURCE_DATE_EPOCH", "1700000000")
    first = tmp_path / "first"
    second = tmp_path / "두 번째 출력"
    for out in (first, second):
        result = _run(
            "build", key_info.agent, out, "--version", 4,
            "--key", key_info.key, "--pubkeys", key_info.pubs,
        )
        assert result.returncode == 0, result.stdout + result.stderr
    assert (first / "ransome-usb-4.zip").read_bytes() == (second / "ransome-usb-4.zip").read_bytes()
    assert (first / "ransome-4.iso").read_bytes() == (second / "ransome-4.iso").read_bytes()
    with zipfile.ZipFile(first / "ransome-usb-4.zip") as zf:
        expected = time.gmtime(1700000000)[:6]
        assert all(info.date_time == expected for info in zf.infolist())


def test_default_epoch(key_info: KeyInfo, tmp_path: Path, monkeypatch: Any) -> None:
    monkeypatch.delenv("SOURCE_DATE_EPOCH", raising=False)
    out = tmp_path / "default-epoch"
    result = _run(
        "build", key_info.agent, out, "--version", 1,
        "--key", key_info.key, "--pubkeys", key_info.pubs,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    with zipfile.ZipFile(out / "ransome-usb-1.zip") as zf:
        assert all(info.date_time == (2026, 1, 1, 0, 0, 0) for info in zf.infolist())


def test_iso_contents(bundle: Bundle) -> None:
    result = subprocess.run(
        ["xorriso", "-indev", str(bundle.iso_path), "-find"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0
    for rel in (
        "./RANSOME/rgagent.exe", "./RANSOME/rg.ini", "./RANSOME/START.bat", "./RANSOME/CHECK.bat",
        "./RANSOME/INSTALL.bat", "./RANSOME/UNINSTALL.bat", "./RANSOME/LICENSES.txt",
        "./RANSOME/guide/guide.html", "./RANSOME/guide/print.html",
        "./RANSOME/README.txt", "./autorun.inf/KEEP.TXT",
    ):
        assert rel in result.stdout


def test_zip_bad_paths_and_links(
    bundle: Bundle, key_info: KeyInfo, tmp_path: Path, monkeypatch: Any
) -> None:
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    monkeypatch.setenv("TMPDIR", str(scratch))
    monkeypatch.setattr(tempfile, "tempdir", None)

    cases = {
        "dotdot": "../escape.txt",
        "absolute": "/absolute.txt",
        "drive": "C:/drive.txt",
        "backslash": "RANSOME\\evil.txt",
    }
    for name, entry in cases.items():
        target = tmp_path / f"{name}.zip"
        shutil.copy(bundle.zip_path, target)
        with zipfile.ZipFile(target, "a") as zf:
            zf.writestr(entry, "x")
        result = _verify(target, key_info.pubs)
        assert result.returncode == 1, entry
        assert "경로" in result.stdout, (entry, result.stdout)
    assert not (scratch / "escape.txt").exists()

    duplicate = tmp_path / "duplicate.zip"
    shutil.copy(bundle.zip_path, duplicate)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        with zipfile.ZipFile(duplicate, "a") as zf:
            zf.writestr("RANSOME/rg.ini", "duplicate")
    result = _verify(duplicate, key_info.pubs)
    assert result.returncode == 1
    assert "중복" in result.stdout

    link = tmp_path / "link.zip"
    shutil.copy(bundle.zip_path, link)
    info = zipfile.ZipInfo("RANSOME/link")
    info.create_system = 3
    info.external_attr = (stat.S_IFLNK | 0o777) << 16
    with zipfile.ZipFile(link, "a") as zf:
        zf.writestr(info, "rg.ini")
    result = _verify(link, key_info.pubs)
    assert result.returncode == 1
    assert "링크" in result.stdout


def test_zip_entry_limit(bundle: Bundle, key_info: KeyInfo, tmp_path: Path) -> None:
    target = tmp_path / "many.zip"
    with zipfile.ZipFile(target, "w", compression=zipfile.ZIP_STORED) as zf:
        for index in range(2001):
            zf.writestr(f"f{index}.txt", "")
    result = _verify(target, key_info.pubs)
    assert result.returncode == 1
    assert "개수" in result.stdout


def test_zip_uncompressed_limit(bundle: Bundle, key_info: KeyInfo, tmp_path: Path) -> None:
    target = tmp_path / "big.zip"
    with zipfile.ZipFile(target, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr("big.bin", b"x")
    data = bytearray(target.read_bytes())
    central = data.index(b"PK\x01\x02")
    struct.pack_into("<I", data, central + 24, 300 * 1024 * 1024 + 1)
    target.write_bytes(data)
    result = _verify(target, key_info.pubs)
    assert result.returncode == 1
    assert "용량" in result.stdout


def test_zip_needs_manifest(key_info: KeyInfo, tmp_path: Path) -> None:
    target = tmp_path / "empty.zip"
    with zipfile.ZipFile(target, "w") as zf:
        zf.writestr("hello.txt", "hello")
    result = _verify(target, key_info.pubs)
    assert result.returncode == 1
    assert "MANIFEST" in result.stdout


def test_zip_root_manifest_layout(bundle: Bundle, key_info: KeyInfo, tmp_path: Path) -> None:
    target = tmp_path / "root-layout.zip"
    with zipfile.ZipFile(target, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for path in sorted(bundle.root.rglob("*")):
            if path.is_file():
                zf.write(path, path.relative_to(bundle.root).as_posix())
    assert _verify(target, key_info.pubs).returncode == 0


def test_usage_exit_codes() -> None:
    assert rgpack.main([]) == 2
    assert rgpack.main(["build"]) == 2
    assert rgpack.main(["verify"]) == 2
    assert rgpack.main(["unknown"]) == 2
    assert rgpack.main(["--help"]) == 0
    assert rgpack.main(["verify", "x", "--installed", "-1"]) == 2
    assert rgpack.main(["build", "a", "b", "--version", "-1", "--key", "k"]) == 2