#!/usr/bin/env python3
"""오래 잠들었다 깬 PC: 시험 빌드(--with ticktest)의 실제 주 반복문에서 틱을 한꺼번에 건너뛰게 한 뒤에도
감시가 곧바로 이어지는지 본다. 건너뛴 뒤 5초 안에 RG SELF(do_tick 안에서 찍힘)가 나오고,
문서 36개를 망가뜨리면 10초 안에 경고(2단계 이상)해야 한다. 고치기 전 코드는 적어도 300초 동안 do_tick 이 멈춘다.
wine 을 처음 띄울 때 첫 계산이 10초 넘게 늦기도 해서(제품 빌드도 같음) 건너뛰기 줄은 40초까지 기다린다.

r1_tick.py <--with ...,ticktest 로 만든 rgagent.exe>

대조: 70초 건너뛰기. 고치기 전 코드에서도 통과해야 한다(시험 장치가 제대로 도는지 보는 것).
검사: 2^31+5000, 30억, 2^32-300000. 부호 있는 틱 비교로는 do_tick 이 멈춘다(2026-12-24, 5판에서 고침).
"""
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from wine_agent import Agent  # noqa: E402

base = pathlib.Path(tempfile.mkdtemp(prefix="rgtick"))
exe = str(base / "rgagent.exe")
shutil.copy(sys.argv[1], exe)
INI = base / "rg.ini"
INI.write_text("[ransome]\npreexist_sec=1\n", encoding="utf-8")
err: "list[str]" = []


def check(ok: bool, name: str, ag: "Agent | None" = None) -> bool:
    print(("ok   " if ok else "실패 ") + name, flush=True)
    if not ok:
        err.append(name)
        if ag:
            print("\n".join("     " + s for _, s in ag.lines[-8:]), flush=True)
    return ok


def docs(where: pathlib.Path, n: int) -> "list[pathlib.Path]":
    where.mkdir(parents=True, exist_ok=True)
    out = [where / f"보고서_{i:02d}.docx" for i in range(n)]
    for p in out:
        p.write_bytes(b"PK\x03\x04" + bytes(3000) + b"PK\x05\x06" + bytes(18))
    return out


def run(tag: str, by: int) -> None:
    d = base / f"j{by}"
    roots = [d / c for c in ("가", "나", "다")]  # wine 은 먼저 있던 하위 폴더의 변경을 알리지 않으므로 폴더마다 뿌리로 준다
    files = [f for r in roots for f in docs(r, 12)]
    time.sleep(1.5)
    ag = Agent(exe, [str(r) for r in roots], "--ini", "Z:" + str(INI).replace("/", "\\"), "--dry-stop", "--record-only", "--no-canary",
               "--run-ms", "60000", "--tick-jump", "1500", str(by), cwd=str(base))  # --run-ms: 시험이 죽어도 에이전트가 남지 않게
    try:
        ready = ag.wait("RG READY", 60)
        if not check(ready is not None, f"[{tag} +{by}] 에이전트 준비", ag):
            return
        assert ready is not None
        t_ready = int(ready.split("tick=")[1].split()[0])
        jl = ag.wait("RG TEST tick-jump", 40)
        if not check(jl is not None, f"[{tag} +{by}] 틱 건너뛰기가 일어남", ag):
            return
        tj = next(t for t, s in ag.lines if s == "RG TEST tick-jump")
        ag.wait("RG SELF", max(0.1, tj + 5 - time.time()))
        check(any(s.startswith("RG SELF") and tj - 0.5 <= t <= tj + 5 for t, s in ag.lines), f"[{tag} +{by}] 건너뛴 뒤 5초 안에 RG SELF(주 반복문이 돈다)", ag)
        t0 = time.time()
        for p in files:
            p.write_bytes(os.urandom(5000))
            time.sleep(0.05)
        hit = None
        while time.time() < t0 + 10 and hit is None:
            hit = next((s for _, s in ag.lines if s.startswith("RG LEVEL") and int(s.split()[2]) >= 2), None)
            if hit is None:
                time.sleep(0.2)
        if check(hit is not None, f"[{tag} +{by}] 건너뛴 뒤 문서 36개를 망가뜨리면 10초 안에 경고", ag):
            assert hit is not None
            dt = (int(hit.split("tick=")[1].split()[0]) - t_ready) % (1 << 32)
            check(dt >= by, f"[{tag} +{by}] 경고 줄의 틱이 건너뛴 뒤의 것(READY 부터 {dt} ms)", ag)
    finally:
        ag.p.kill()
        ag.close(20)
        subprocess.run(["pkill", "-f", exe], check=False)
        time.sleep(1)


run("대조", 70000)
ctl_ok = not err
for by in (2147488648, 3000000000, 4294667296):
    run("검사", by)
shutil.rmtree(base, ignore_errors=True)
if not ctl_ok:
    print("대조가 실패해 검사 결과를 믿을 수 없음")
print("\n".join(err) or "tick ok")
sys.exit(bool(err))
