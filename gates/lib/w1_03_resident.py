#!/usr/bin/env python3
"""상주 실행: 폴더를 안 주면 디스크 맨 위와 내 문서에 미끼를 놓고, 끝나도 남기고, 다시 떠도 늘리지 않는다.
Z:(호스트 전체)를 감시하지 않도록 C: 만 있는 wine 사본에서 돌린다."""
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import time

exe = pathlib.Path(sys.argv[1])
base = pathlib.Path(tempfile.mkdtemp(prefix="rgres"))
P = base / "wine"
shutil.copytree(os.environ["WINEPREFIX"], P, symlinks=True)
(P / "dosdevices" / "z:").unlink()
C = P / "drive_c"
for old in list(C.glob("*.xlsx")) + list(C.glob("*.docx")):
    old.unlink()
user = next(p for p in (C / "users").iterdir() if p.name != "Public")
docs = user / "Documents"
if docs.is_symlink():
    docs.unlink()
docs.mkdir(exist_ok=True)
for old in list(docs.glob("!000_*")) + list(docs.glob("힣_*")):
    old.unlink()
(docs / "메모.txt").write_text("내 글", encoding="utf-8")
(C / "ra").mkdir()
shutil.copy(exe, C / "ra" / "rgagent.exe")
env = {**os.environ, "WINEPREFIX": str(P)}
err: list[str] = []


def start(ms: int) -> "subprocess.Popen[bytes]":
    return subprocess.Popen(["wine", r"C:\ra\rgagent.exe", "--resident", "--log-stdout", "--record-only", "--run-ms", str(ms)],
                            env=env, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)


def decoys() -> "list[str]":
    return sorted(str(q.relative_to(C)) for d in (C, docs) for q in d.iterdir() if q.name[:4] in ("!000", "힣_보관"[:4]))


want = sorted(["!000_예산.xlsx", "힣_보관.docx", *(f"users/{user.name}/Documents/{n}" for n in ("!000_예산.xlsx", "힣_보관.docx"))])
for turn in (1, 2):
    out = start(5000).communicate(timeout=90)[0].decode("utf-8", "replace")
    if "RG READY roots=1" not in out:
        err.append(f"{turn}번째 실행이 C: 하나를 감시하지 않음: {out[-300:]}")
    if decoys() != want:
        err.append(f"{turn}번째 실행 뒤 미끼 {decoys()} (바라는 것 {want})")
p = start(50000)
time.sleep(8)
(docs / "힣_보관.docx").write_bytes(os.urandom(6144))
out = p.communicate(timeout=120)[0].decode("utf-8", "replace")
if not any(s.startswith("RG LEVEL") and not s.startswith("RG LEVEL 0") for s in out.splitlines()):
    err.append("내 문서의 미끼가 바뀌었는데 단계가 오르지 않음")
for q in (C / "!000_예산.xlsx", C / "힣_보관.docx", docs / "!000_예산.xlsx", docs / "힣_보관.docx"):
    q.unlink(missing_ok=True)
desk = user / "Desktop"
if desk.is_symlink():
    desk.unlink()
desk.mkdir(exist_ok=True)
q2 = subprocess.Popen(["wine", r"C:\ra\rgagent.exe"], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
time.sleep(8)
for where in (docs, desk):  # 파일을 두 번 눌러 실행한 것과 같다
    if not (where / "!000_예산.xlsx").is_file():
        err.append(f"인자 없이 실행했는데 {where.name} 을 감시하지 않음")
if q2.poll() is not None:
    err.append("인자 없이 실행한 프로그램이 바로 끝남")
subprocess.run(["wineserver", "-k"], env=env, timeout=30, check=False)
shutil.rmtree(base, ignore_errors=True)
print("\n".join(err) or "상주 미끼 ok")
sys.exit(1 if err else 0)
