#!/usr/bin/env python3
"""꾸러미 만들기와 변조 거부."""
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import zipfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
T = pathlib.Path(tempfile.mkdtemp(prefix="rgpack"))
key = T / "k.pem"
subprocess.run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", str(key)], check=True)
der = subprocess.run(["openssl", "pkey", "-in", str(key), "-pubout", "-outform", "DER"], check=True, capture_output=True).stdout
pubs = T / "pub.txt"
pubs.write_text(f"DEV {der[-32:].hex()}\nREL {'00' * 32}\n")
exe = T / "a.exe"
exe.write_bytes(b"MZ" + os.urandom(5000))


def run(*a: object) -> "subprocess.CompletedProcess[str]":
    return subprocess.run([sys.executable, str(ROOT / "tools/pack.py"), *map(str, a)], capture_output=True, text=True)


out = T / "out"
r = run("build", exe, out, "--version", 7, "--key", key, "--pubkeys", pubs)
if r.returncode:
    sys.exit("build 실패: " + r.stdout + r.stderr)
d = out / "RANSOME"
want = ["rgagent.exe", "rg.ini", "START.bat", "CHECK.bat", "INSTALL.bat", "UNINSTALL.bat", "LICENSES.txt", "MANIFEST.txt", "MANIFEST.sig", "guide/guide.html", "guide/print.html", "README.txt"]
miss = [w for w in want if not (d / w).is_file()]
if miss or not (out / "autorun.inf").is_dir() or not (out / "ransome-usb-7.zip").is_file() or not (out / "ransome-7.iso").is_file():
    sys.exit(f"빠진 것: {miss} {sorted(p.name for p in out.iterdir())}")
for name in ("README.txt", "rg.ini", "LICENSES.txt"):  # 옛 메모장은 LF 만 있으면 한 줄로 보인다
    text = (d / name).read_bytes()
    if not text.startswith(b"\xef\xbb\xbf") or b"\n" in text.replace(b"\r\n", b""):
        sys.exit(f"{name} 은 BOM 과 CRLF 여야 함")
bat = b"".join((d / f"{n}.bat").read_bytes() for n in ("START", "CHECK", "INSTALL", "UNINSTALL"))
if any(b > 127 for b in bat) or b"\r\n" not in bat:
    sys.exit("배치 파일은 ASCII 와 CRLF 여야 함")
bad = []


def expect(name: str, ok: bool, *a: object) -> None:
    q = run("verify", *a, "--pubkeys", pubs)
    if (q.returncode == 0) != ok:
        bad.append(f"{name}: 종료 값 {q.returncode} {q.stdout[-200:]}{q.stderr[-300:]}")


expect("정상 폴더", True, d)
expect("정상 zip", True, out / "ransome-usb-7.zip")
expect("낮은 판", False, d, "--installed", 8)


def mut(name: str, f: "object") -> None:
    c = T / "c"
    shutil.rmtree(c, ignore_errors=True)
    shutil.copytree(d, c)
    f(c)  # type: ignore[operator]
    expect(name, False, c)


def flip(c: pathlib.Path) -> None:
    b = bytearray((c / "rgagent.exe").read_bytes())
    b[100] ^= 1
    (c / "rgagent.exe").write_bytes(b)


def man(a: str, b: str) -> object:
    def f(c: pathlib.Path) -> None:
        m = c / "MANIFEST.txt"
        m.write_text(m.read_text().replace(a, b, 1))
    return f


mut("바이트 바꿈", flip)
mut("여분 파일", lambda c: (c / "x.lnk").write_bytes(b"1"))
mut("파일 빠짐", lambda c: (c / "README.txt").unlink())
mut("서명 없음", lambda c: (c / "MANIFEST.sig").unlink())
mut("서명 바꿈", lambda c: (c / "MANIFEST.sig").write_bytes(os.urandom(64)))
mut("목록 고침", man("version 7", "version 9"))
mut("경로 탈출", man("rgagent.exe", "../rgagent.exe"))
mut("링크", lambda c: ((c / "rg.ini").unlink(), (c / "rg.ini").symlink_to("/etc/hostname")))
z = T / "t.zip"
shutil.copy(out / "ransome-usb-7.zip", z)
with zipfile.ZipFile(z, "a") as f:
    f.writestr("../evil.txt", "x")
expect("zip 경로 탈출", False, z)
shutil.rmtree(T)
print("\n".join(bad) or "pack ok")
sys.exit(bool(bad))
