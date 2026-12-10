#!/usr/bin/env python3
"""빠른 점검: 찾아야 할 것과 찾으면 안 되는 것을 섞은 폴더로 확인한다."""
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import zipfile

exe = sys.argv[1]
D = pathlib.Path(tempfile.mkdtemp(prefix="rgcheck"))
U = D / "이동식 디스크"
(U / "자료" / "하위").mkdir(parents=True)


def put(rel: str, b: bytes) -> None:
    p = U / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(b)


def run(*a: str) -> "tuple[int, list[str]]":
    r = subprocess.run(["wine", exe, *a], capture_output=True, timeout=120)
    return r.returncode, [x for x in r.stdout.decode("utf-8", "replace").replace("\r", "").split("\n") if x.startswith("RG")]


def win(p: pathlib.Path) -> str:
    return "Z:" + str(p).replace("/", "\\")


with zipfile.ZipFile(U / "자료" / "정상.docx", "w") as z:
    z.writestr("word/document.xml", "<a/>" * 200)
put("자료/보고서.pdf", b"%PDF-1.7\n" + b"x" * 5000)
put("자료/설명.txt", ("개인정보 처리방침을 바꾸었습니다. 파일을 암호화해 보관하고 복구 절차는 관리자에게 문의하세요.\n" * 5).encode())
put("설치/setup.exe", b"MZ" + b"\0" * 500)
put("자료/v1.2.pdf", b"%PDF-1.4\n" + b"y" * 900)
put("배포.tar.gz", b"\x1f\x8b" + b"z" * 100)
(U / "autorun.inf").mkdir()
rc, out = run("--check", win(U), "--quiet")
err = []
if rc != 0 or not out or "suspicious=0" not in out[-1] or len(out) != 1:
    err.append(f"깨끗한 폴더에서 {rc} {out}")
(U / "autorun.inf").rmdir()
put("autorun.inf", b"[autorun]\r\nopen=a.exe\r\n")
put("자료/견적서.pdf.exe", b"MZ" + b"\0" * 300)
put("자료/사진.jpg" + " " * 30 + ".scr", b"MZ" + b"\0" * 300)
put("자료/계약\u202excod.exe", b"MZ" + b"\0" * 300)
put("자료/하위/깨진 문서.xlsx", os.urandom(9000))
put("자료/하위/깨진 그림.png", os.urandom(9000))
put("자료/README_RESTORE.txt", b"ALL YOUR FILES HAVE BEEN ENCRYPTED!\r\nTo recover your files you must pay 0.5 BTC (bitcoin) to the wallet below within 72 hours.\r\nDownload Tor Browser and open http://example.onion\r\nYour personal ID: AAAA-BBBB\r\nDo not rename encrypted files. Contact us to buy the decryption key.\r\n")
rc, out = run("--check", win(U), "--quiet")
kinds = [x.split()[2] for x in out if x.startswith("RG CHECK ") and "done" not in x]
for k, n in (("autorun", 1), ("double_ext", 1), ("spaces", 1), ("rlo", 1), ("damaged", 2), ("note", 1)):
    if kinds.count(k) != n:
        err.append(f"{k} 가 {kinds.count(k)}개(기대 {n})")
if rc != 1:
    err.append(f"수상한 폴더의 종료 값 {rc}")
if any("정상.docx" in x or "보고서" in x or "설명" in x or "setup.exe" in x for x in out):
    err.append("정상 파일을 수상하다고 함")
if not (U / "자료" / "견적서.pdf.exe").exists() or run("--check", win(U / "없음"), "--quiet")[0] != 3:
    err.append("없는 폴더의 종료 값이 3 이 아니거나 파일이 지워짐")
print("\n".join(err) or "check ok")
if err:
    print("\n".join(out[-25:]))
shutil.rmtree(D)
sys.exit(bool(err))
