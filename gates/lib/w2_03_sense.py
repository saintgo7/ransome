#!/usr/bin/env python3
"""프로세스 감지 모듈 시험: 이름만 같은 무해한 프로그램을 띄우고 사건이 나오는지 본다."""
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time

exe = sys.argv[1]
idle = sys.argv[2]  # 아무 일도 하지 않고 3초 뒤 끝나는 프로그램
d = tempfile.mkdtemp(prefix="rgsense")
env = dict(os.environ)


def spawn(name: str, *args: str) -> "subprocess.Popen[bytes]":
    p = os.path.join(d, name)
    shutil.copy(idle, p)
    return subprocess.Popen(["wine", p, *args], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env)


srv = socket.socket()
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
p = subprocess.Popen(["wine", exe, "--run-ms", "16000"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
time.sleep(5)
kids = [spawn("vssadmin.exe", "delete", "shadows", "/all", "/quiet"), spawn("ollama.exe", "serve")]
time.sleep(2.5)
kids += [spawn("notepad.exe", "메모.txt"), spawn("vssadmin.exe", "list", "shadows")]
out = p.communicate(timeout=90)[0].decode("utf-8", "replace")
for k in kids:
    k.wait(30)
ev = [x.split()[1:] for x in out.splitlines() if x.startswith("EV ")]
err = []
if sum(1 for e in ev if e[0] == "8") != 1:
    err.append("CMD_INHIBIT 가 정확히 1개가 아님(delete shadows 는 세고 list shadows 는 세지 않는다)")
if not any(e[0] == "6" and int(e[3]) & 0x200 for e in ev):
    err.append("LLM 실행기의 PROC_START 표지(0x200) 없음")
if sum(1 for e in ev if e[0] == "6") < 4:
    err.append("PROC_START 가 4개 미만")
if not any(x.startswith("CMD ") and "delete shadows" in x for x in out.splitlines()):
    err.append("rg_host_note_cmd 로 명령줄을 적지 않음")
if not any(x.startswith("CAPS ") and int(x.split()[1]) & 32 for x in out.splitlines()):
    err.append("특징 36 의 32 비트를 더하지 않음")
print("\n".join(err) or f"sense ok: {len(ev)} events")
if err:
    print(out[-2500:])
shutil.rmtree(d, ignore_errors=True)
sys.exit(bool(err))
