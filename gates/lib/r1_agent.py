#!/usr/bin/env python3
"""완성된 에이전트로 보는 시험: 긴 경로, 남은 미끼 치우기, 이름표 가로채기, 디스크 잠금 안내, 암호 걸린 오피스 문서.

r1_agent.py <rgagent.exe> <idle.exe> <squat.exe>
"""
import hashlib
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from wine_agent import Agent  # noqa: E402

base = pathlib.Path(tempfile.mkdtemp(prefix="rgr1"))
exe = str(base / "rgagent.exe")  # 같은 에이전트를 찾을 때 파일 이름을 본다
shutil.copy(sys.argv[1], exe)
INI = base / "rg.ini"
INI.write_text("[ransome]\npreexist_sec=1\n", encoding="utf-8")
OLE = bytes.fromhex("D0CF11E0A1B11AE1")
err: "list[str]" = []


def start(roots: "list[pathlib.Path]", *a: str, canary: bool = False, ms: int = 60000) -> Agent:
    ag = Agent(exe, [str(r) for r in roots], "--ini", "Z:" + str(INI).replace("/", "\\"), "--dry-stop", "--record-only", "--run-ms", str(ms), *([] if canary else ["--no-canary"]), *a, cwd=str(base))
    if not ag.wait("RG READY", 60):
        sys.exit("에이전트가 준비되지 않음: " + " / ".join(s for _, s in ag.lines[-5:]))
    time.sleep(1.5)
    return ag


def top(ag: Agent) -> int:
    return max([int(s.split()[2]) for _, s in ag.lines if s.startswith("RG LEVEL")], default=0)


def said(ag: Agent, text: str) -> bool:
    return any(s.startswith(text) for _, s in ag.lines)


def docs(where: pathlib.Path, n: int, ext: str = "docx") -> "list[pathlib.Path]":
    where.mkdir(parents=True, exist_ok=True)
    out = [where / f"보고서_{i:02d}.{ext}" for i in range(n)]
    for p in out:
        p.write_bytes((b"PK\x03\x04" if ext == "docx" else OLE) + bytes(3000) + b"PK\x05\x06" + bytes(18))
    return out


def rewrite(files: "list[pathlib.Path]", head: bytes = b"") -> None:
    for p in files:
        p.write_bytes(head + os.urandom(5000))
        time.sleep(0.05)


def spawn(name: str, *a: str) -> "subprocess.Popen[bytes]":
    p = base / name
    shutil.copy(sys.argv[2], p)
    return subprocess.Popen(["wine", str(p), *a], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def check(ok: bool, name: str, ag: "Agent | None" = None) -> None:
    print(("ok   " if ok else "실패 ") + name, flush=True)
    if not ok:
        err.append(name)
        if ag:
            print("\n".join("     " + s for _, s in ag.lines[-12:]))


# 한글은 UTF-8 로 세 바이트라 윈도에서 흔한 길이의 경로도 256바이트를 넘는다
d = base / "긴" / "이천이십육년도_민원봉사과_주민등록_담당자_인수인계_자료" / "하반기_정기점검_결과_보고서_모음_최종본_수정본" / "담당자별로_나누어_보관한_증빙_문서_사본과_결재_서류_묶음_모음"
f = docs(d, 12)
assert len(str(f[0]).encode()) > 256 and len(str(f[0])) < 240, len(str(f[0]).encode())
time.sleep(1.5)
ag = start([d])
rewrite(f)
time.sleep(2)
check(top(ag) >= 2, "긴 경로의 문서가 망가지면 경고한다", ag)
ag.p.kill()

# 암호를 건 docx 는 OLE 머리로, 보고서 프로그램의 xls 는 HTML 로 저장된다
d = base / "암호"
f, x = docs(d, 12), docs(d, 12, "xls")
time.sleep(1.5)
ag = start([d])
rewrite(f, OLE)
for p in x:
    p.write_text("<html><table><tr><td>매출</td></tr></table></html>" * 40, encoding="utf-8")
    time.sleep(0.05)
time.sleep(2)
check(top(ag) == 0, "암호 걸린 문서와 HTML 표를 망가진 것으로 보지 않는다", ag)
rewrite(x[:10])
time.sleep(2)
check(top(ag) >= 2, "같은 xls 가 정말 망가지면 경고한다", ag)
ag.p.kill()

# 강제로 끝난 실행이 남긴 미끼는 다음 실행이 치우고, 이름만 같은 사용자 파일은 건드리지 않는다
d = base / "미끼" / "a"
u = base / "미끼" / "b"
d.mkdir(parents=True)
u.mkdir()
mine = u / "!000_예산.xlsx"
mine.write_bytes(b"my own budget")
ag = start([d, u], canary=True)
left = sorted(p.name for p in d.iterdir())
ag.p.kill()
subprocess.run(["pkill", "-f", exe], check=False)
time.sleep(1.5)
check(len(left) == 2, "미끼 두 개를 놓는다", ag)
ag = start([d, u], canary=True, ms=4000)
ag.close(40)
check(not list(d.iterdir()), "다음 실행이 끝나며 남은 미끼까지 치운다", ag)
check([hashlib.sha256(p.read_bytes()).hexdigest() for p in u.iterdir()] == [hashlib.sha256(b"my own budget").hexdigest()], "이름이 같은 사용자 파일은 그대로다", ag)

# 잠그는 명령만 보이면 켜 두라고, 문서까지 망가지면 멈추라고 안내한다
d = base / "잠금"
f = docs(d, 12)
time.sleep(1.5)
ag = start([d])
time.sleep(2)
kid = spawn("manage-bde.exe", "-status")
time.sleep(2.5)
check(top(ag) == 0, "BitLocker 조회에는 반응하지 않는다", ag)
kid.wait(30)
kid = spawn("manage-bde.exe", "-on", "C:", "-RecoveryPassword")
time.sleep(3)
check(top(ag) == 1 and said(ag, "RG ADVICE keep-on"), "잠그는 명령만 보이면 주의를 띄우고 켜 두라고 한다", ag)
rewrite(f)
time.sleep(2)
check(top(ag) >= 2 and said(ag, "RG ADVICE stop"), "문서까지 망가지면 멈추라는 안내로 바꾼다", ag)
kid.wait(30)
ag.p.kill()

# 이름표를 다른 프로그램이 먼저 차지해도 조용히 끝나지 않는다. 진짜 같은 에이전트가 있으면 둘째는 끝난다
def resident(ms: int) -> "subprocess.Popen[bytes]":
    return subprocess.Popen(["wine", exe, "--resident", "--portable", "Z:" + str(d).replace("/", "\\"), "--no-canary", "--record-only", "--log-stdout", "--run-ms", str(ms)], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, cwd=base)


shutil.copy(sys.argv[3], base / "squat.exe")
sq = subprocess.Popen(["wine", str(base / "squat.exe")], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
time.sleep(2)
a = resident(5000)
out = a.communicate(timeout=60)[0].decode("utf-8", "replace")
check("RG READY" in out and "RG LEVEL 1" in out, "이름표를 빼앗겨도 돌고 주의를 띄운다")
if err and err[-1].startswith("이름표"):
    print(out[-800:])
sq.kill()
subprocess.run(["pkill", "-f", str(base / "squat.exe")], check=False)
time.sleep(1)
a = resident(9000)
time.sleep(4)
t = time.time()
b = resident(9000)
out = b.communicate(timeout=60)[0].decode("utf-8", "replace")
took = time.time() - t
first = a.communicate(timeout=60)[0].decode("utf-8", "replace")
check("RG READY" in first and "RG READY" not in out and "usage" not in out and took < 5, "같은 에이전트가 이미 돌면 둘째는 바로 끝난다")
if err and err[-1].startswith("같은"):
    print(first[-400:], "---", out[-400:], took)

subprocess.run(["pkill", "-f", exe], check=False)
shutil.rmtree(base, ignore_errors=True)
print("실패: " + ", ".join(err) if err else "R1 ok")
sys.exit(bool(err))
