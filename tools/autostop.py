#!/usr/bin/env python3
"""자동 멈춤(auto_stop_sec)을 잰다. 두 부분으로 나눈다.

reach: 모의 공격 14종을 초당 14개와 38개로 계속 돌려, 자동 멈춤이 시작되는 3단계까지 가는지와 그때까지 잃은 파일 수를 본다.
       campaign.py 는 첫 경고 3초 뒤 공격을 끊으므로 3단계까지 가는지는 여기서 따로 잰다. 화면 없이(--record-only) 단계만 본다.
stop : 화면을 켠 에이전트(auto_stop_sec=60, --dry-stop)에 빠른 손상을 계속 주어, 아무도 건드리지 않을 때
       에이전트가 스스로 멈추기를 누르기까지 잃은 파일 수를 본다. 시험의 멈춤은 요청 시각이지 최대 절전이 끝난 시각이 아니다.

autostop.py <에이전트.exe> <결과.json> [--part reach|stop|all]
스스로 만든 임시 폴더의 가짜 문서만 바꾼다. 미끼는 끈다. 한 번에 하나만 돌린다.
화면은 전용 Xvfb 에 띄워, 다른 시험의 마우스·키 입력이 자동 멈춤을 취소하지 못하게 한다.
"""
import argparse
import datetime
import hashlib
import json
import os
import pathlib
import random
import shutil
import statistics
import subprocess
import sys
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "gates" / "lib"))
from wine_agent import Agent  # noqa: E402  # pyright: ignore[reportMissingImports]

AUTO = 60
REACH_RATES = (14.0, 38.0)          # 알려진 랜섬웨어 계열의 중간 속도 대역(초당 파일)
REACH_CAP = 90.0                    # 공격을 이만큼(초)만 돌린다
STOP_PLAN = ("copy_delete:14:3", "copy_delete:38:3", "copy_delete:282:3", "rename_first:38:3")
NOISE = [os.urandom(3026) for _ in range(64)]


def private_display() -> "subprocess.Popen[bytes]":
    for n in range(90, 100):
        if os.path.exists(f"/tmp/.X11-unix/X{n}"):
            continue
        x = subprocess.Popen(["Xvfb", f":{n}", "-screen", "0", "1024x768x24"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(1)
        if x.poll() is None and os.path.exists(f"/tmp/.X11-unix/X{n}"):
            os.environ["DISPLAY"] = f":{n}"
            return x
        x.kill()
    sys.exit("Xvfb 를 띄우지 못함")


def sim(*a: object, env: "dict[str, str]") -> "subprocess.CompletedProcess[str]":
    return subprocess.run([sys.executable, "-m", "sim.ransim", *map(str, a)], cwd=ROOT, capture_output=True, text=True, env=env)


def walls(ag: Agent, level: int) -> "list[float]":
    """그 단계 이상이 된 에이전트 벽시계(초)"""
    out = []
    for _, s in ag.lines:
        if s.startswith("RG LEVEL") and int(s.split()[2]) >= level:
            out.append(int(s.split("wall=")[1].split()[0]) / 1000)
    return out


def seen(ag: Agent, prefix: str) -> "float | None":
    """그 줄을 읽은 시각(초). 에이전트가 낸 뒤 곧바로 읽는다"""
    return next((t for t, s in ag.lines if s.startswith(prefix)), None)


def reach_once(exe: str, profile: str, rate: float) -> "dict[str, object]":
    base = pathlib.Path(tempfile.mkdtemp(prefix="rgauto"))
    env = dict(os.environ, RG_SIM_REGISTRY=str(base / "reg.json"))
    box = base / "a" / "b" / "자료"
    box.parent.mkdir(parents=True)
    try:
        r = sim("init", box, "--files", int(rate * REACH_CAP) + 60, "--dirs", 8, "--seed", 1, env=env)
        if r.returncode:
            sys.exit("init 실패: " + r.stderr)
        ini = base / "rg.ini"
        ini.write_text("[ransome]\npreexist_sec=1\n", encoding="utf-8")
        roots = [str(box)] + [str(p) for p in sorted(box.rglob("*")) if p.is_dir()]
        time.sleep(1.5)
        ag = Agent(exe, roots[:32], "--ini", "Z:" + str(ini).replace("/", "\\"), "--dry-stop", "--record-only", "--no-canary", "--run-ms", "300000", cwd=str(base))
        try:
            if not ag.wait("RG READY", 60):
                sys.exit("에이전트가 준비되지 않음")
            time.sleep(2 + random.Random(f"{profile} {rate}").random())
            truth = base / "truth.jsonl"
            p = subprocess.Popen([sys.executable, "-m", "sim.ransim", "run", str(box), "--profile", profile, "--rate", str(rate), "--truth", str(truth), "--seed", "1"],
                                 cwd=ROOT, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
            end = time.time() + REACH_CAP
            while time.time() < end and p.poll() is None and not walls(ag, 3):
                time.sleep(0.05)
            time.sleep(1)
            p.kill()
            p.communicate()
            rows = [json.loads(x) for x in truth.read_text(encoding="utf-8").splitlines() if x.endswith("}")]
            kills = [x["wall"] / 1000 for x in rows if x["op"] == "destroy"]
            res: "dict[str, object]" = {"part": "reach", "profile": profile, "rate": rate, "destroyed": len(kills)}
            for lv in (2, 3):
                w = walls(ag, lv)
                res[f"loss_l{lv}"] = sum(k <= w[0] for k in kills) if w else None
                res[f"sec_l{lv}"] = round(w[0] - kills[0], 2) if w and kills else None
            res["lines"] = [s for _, s in ag.lines if s.startswith("RG LEVEL")]
            return res
        finally:
            ag.p.kill()
            ag.p.wait()
            subprocess.run(["pkill", "-f", str(base)], check=False)
    finally:
        r = sim("restore", box, env=env)
        shutil.rmtree(base, ignore_errors=True)


def damage(how: str, p: pathlib.Path, i: int) -> None:
    q, data = p.with_name(p.name + ".locked"), NOISE[i % 64]
    if how == "copy_delete":
        q.write_bytes(data)
        p.unlink()
    elif how == "rename_first":
        p.rename(q)
        with open(q, "r+b") as h:
            h.write(data)
    else:
        sys.exit(f"모르는 방식: {how}")


def stop_once(exe: str, how: str, rate: float, k: int) -> "dict[str, object]":
    base = pathlib.Path(tempfile.mkdtemp(prefix="rgauto"))
    try:
        (base / "rg.ini").write_text(f"[ransome]\npreexist_sec=1\nauto_stop_sec={AUTO}\ncontact_name=전산 담당\n", encoding="utf-8")
        shutil.copy(exe, base / "rgagent.exe")
        dirs = [base / "w" / f"d{i}" for i in range(8)]
        for d in dirs:
            d.mkdir(parents=True)
        files = int(rate * (AUTO + 25))  # 3단계가 늦어도 멈출 때까지 공격이 이어지게
        docs = [dirs[i % 8] / f"보고서_{i:05d}.docx" for i in range(files)]
        for p in docs:
            p.write_bytes(b"PK\x03\x04" + bytes(3000) + b"PK\x05\x06" + bytes(18))
        time.sleep(1.5)
        ag = Agent(str(base / "rgagent.exe"), [str(d) for d in dirs], "--ini", "Z:" + str(base / "rg.ini").replace("/", "\\"),
                   "--dry-stop", "--no-canary", "--run-ms", "300000", cwd=str(base))
        try:
            ready = ag.wait("RG READY", 60)
            if not ready or f" auto={AUTO}" not in ready:
                sys.exit(f"에이전트가 자동 멈춤을 켜고 준비되지 않음: {ready}")
            time.sleep(2 + random.Random(f"{how} {rate} {k}").random())
            t0, done = time.time(), []
            for i, p in enumerate(docs):
                if i % 16 == 0 and seen(ag, "RG STOP"):
                    break  # 멈춘 PC 는 더 망가지지 않는다
                damage(how, p, i)
                done.append(time.time())
                time.sleep(max(0.0, t0 + (i + 1) / rate - time.time()))
            ag.wait("RG STOP", 15)
            time.sleep(1)
        finally:
            ag.p.kill()
            ag.p.wait()
        l2, l3 = walls(ag, 2), walls(ag, 3)
        start, fire, stop = seen(ag, "RG AUTOSTOP start"), seen(ag, "RG AUTOSTOP fire"), seen(ag, "RG STOP")
        stop_line = next((s for _, s in ag.lines if s.startswith("RG STOP")), None)
        cancel = next((s for _, s in ag.lines if s.startswith("RG AUTOSTOP cancel")), None)
        return {"part": "stop", "how": how, "rate": rate, "got_rate": round(len(done) / max(0.001, done[-1] - t0)) if done else 0, "files": files, "damaged": len(done),
                "loss_l2": sum(d <= l2[0] for d in done) if l2 else None, "loss_l3": sum(d <= l3[0] for d in done) if l3 else None,
                "loss_stop": sum(d <= stop for d in done) if stop else None,
                "sec_l2": round(l2[0] - t0, 2) if l2 else None, "sec_l3": round(l3[0] - t0, 2) if l3 else None,
                "sec_start_to_fire": round(fire - start, 2) if start and fire else None, "sec_stop": round(stop - t0, 2) if stop else None,
                "stop_line": stop_line, "cancel": cancel,
                "lines": [f"{t - t0:.2f} {s}" for t, s in ag.lines if s.startswith(("RG LEVEL", "RG AUTOSTOP", "RG STOP", "RG UI"))]}
    finally:
        shutil.rmtree(base, ignore_errors=True)


def spread(vals: "list[float]") -> "dict[str, float] | None":
    return {"median": statistics.median(vals), "max": max(vals), "min": min(vals)} if vals else None


def main() -> int:
    a = argparse.ArgumentParser()
    a.add_argument("exe")
    a.add_argument("out")
    a.add_argument("--part", choices=("reach", "stop", "all"), default="all")
    a.add_argument("--smoke", action="store_true", help="빠른 확인: copy_delete 초당 38개만 한 번씩")
    o = a.parse_args()
    plan, rates = (("copy_delete:38:1",), (38.0,)) if o.smoke else (STOP_PLAN, REACH_RATES)
    exe = str(pathlib.Path(o.exe).resolve())
    x = private_display()
    rows: "list[dict[str, object]]" = []
    try:
        if o.part in ("stop", "all"):
            for job in plan:
                how, rate, runs = job.split(":")
                for k in range(int(runs)):
                    rows.append(stop_once(exe, how, float(rate), k))
                    print({k: v for k, v in rows[-1].items() if k != "lines"}, flush=True)
        if o.part in ("reach", "all"):
            profiles = ["copy_delete"] if o.smoke else subprocess.run([sys.executable, "-m", "sim.ransim", "profiles"], cwd=ROOT, capture_output=True, text=True, check=True).stdout.split()
            for rate in rates:
                for name in profiles:
                    rows.append(reach_once(exe, name, rate))
                    print({k: v for k, v in rows[-1].items() if k != "lines"}, flush=True)
    finally:
        x.kill()
    summary: "dict[str, object]" = {"auto_stop_sec": AUTO}
    stops = [r for r in rows if r["part"] == "stop"]
    summary["stop"] = [{"how": how, "rate": rate, "runs": len(m), "stopped": sum(str(r["stop_line"] or "").startswith("RG STOP dry") and not r["cancel"] for r in m),
                        "loss_l2": spread([float(str(r["loss_l2"])) for r in m if r["loss_l2"] is not None]),
                        "loss_l3": spread([float(str(r["loss_l3"])) for r in m if r["loss_l3"] is not None]),
                        "loss_stop": spread([float(str(r["loss_stop"])) for r in m if r["loss_stop"] is not None]),
                        "sec_stop": spread([float(str(r["sec_stop"])) for r in m if r["sec_stop"] is not None])}
                       for how, rate in dict.fromkeys((str(r["how"]), float(str(r["rate"]))) for r in stops)
                       for m in [[r for r in stops if (r["how"], r["rate"]) == (how, rate)]]]
    reach = [r for r in rows if r["part"] == "reach"]
    summary["reach"] = [{"rate": rate, "runs": len(m), "reached_l3": sum(r["loss_l3"] is not None for r in m),
                         "never_l3": [r["profile"] for r in m if r["loss_l3"] is None],
                         "loss_l3": spread([float(str(r["loss_l3"])) for r in m if r["loss_l3"] is not None]),
                         "sec_l3": spread([float(str(r["sec_l3"])) for r in m if r["sec_l3"] is not None])}
                        for rate in rates for m in [[r for r in reach if r["rate"] == rate]] if m]
    head = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=ROOT, capture_output=True, text=True).stdout.strip()
    pathlib.Path(o.out).write_text(json.dumps({"date": datetime.date.today().isoformat(), "commit": head, "where": "wine (Linux), private Xvfb, no input",
                                               "agent_sha256": hashlib.sha256(pathlib.Path(exe).read_bytes()).hexdigest(),
                                               "summary": summary, "runs": rows}, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
