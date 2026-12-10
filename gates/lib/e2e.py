#!/usr/bin/env python3
"""끝까지 시험: wine 의 에이전트가 모의 행위를 얼마나 빨리 알아채는지, 정상 작업에 경고하지 않는지 잰다.

e2e.py <에이전트.exe> --out <결과.json> [--profiles a,b] [--benign a,b] [--rate 20] [--files 240] [--decoys 0|1] [--agent-decoys 0|1] [--seed N]
손실은 한 번에 하나씩 돌려 잰다. 여럿을 함께 돌리면 wine 서버 하나를 나눠 써서 늦게 나온다(혼자 0.37초, 다섯이면 0.4~3.7초).
손실 = 첫 경고(2단계) 시각까지 망가진 파일 수. 모의기의 정답 줄과 에이전트의 벽시계로 계산한다.
"""
import argparse
import json
import os
import pathlib
import random
import shutil
import subprocess
import sys
import tempfile
import time

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE))
from wine_agent import Agent  # noqa: E402


# 문서보안 제품은 문서 머리를 바꾼다. 쓰는 곳에서는 설정에 그 머리 값을 적어야 경고하지 않는다(안 적으면 2단계가 맞다).
INI = {"drm_header": "known_magic=524744524d303100\n"}


def sim(mod: str, *a: object, env: "dict[str, str] | None" = None) -> "subprocess.CompletedProcess[str]":
    return subprocess.run([sys.executable, "-m", f"sim.{mod}", *map(str, a)], cwd=ROOT, capture_output=True, text=True, env=env)


def levels(ag: Agent) -> "list[tuple[int, int, str]]":
    out = []
    for _, s in ag.lines:
        if s.startswith("RG LEVEL"):
            kv = dict(x.split("=", 1) for x in s.split() if "=" in x)
            out.append((int(kv["wall"]), int(s.split()[2]), s))
    return out


def one(exe: str, kind: str, name: str, o: argparse.Namespace) -> "dict[str, object]":
    base = pathlib.Path(tempfile.mkdtemp(prefix="rge2e"))
    env = dict(os.environ, RG_SIM_REGISTRY=str(base / "reg.json"))
    box = base / "a" / "b" / "자료"
    box.parent.mkdir(parents=True)
    r = sim("ransim", "init", box, "--files", o.files, "--dirs", 8, "--seed", o.seed, *(["--decoys"] if o.decoys else []), env=env)
    if r.returncode:
        sys.exit("init 실패: " + r.stderr)
    ini = base / "rg.ini"
    ini.write_text("[ransome]\npreexist_sec=1\ncontact_name=전산 담당\ncontact_phone=031-000-0000\n" + INI.get(name, ""), encoding="utf-8")
    before = {"unzip": "zip_make", "bulk_delete": "copy_tree"}.get(name)  # 앞 단계가 있어야 하는 정상 작업
    if before and sim("benign", box, "--task", before, env=env).returncode:
        sys.exit(f"{before} 실패")
    roots = [str(box)] + [str(p) for p in sorted(box.rglob("*")) if p.is_dir()]
    time.sleep(1.5)
    ag = Agent(exe, roots[:32], "--ini", "Z:" + str(ini).replace("/", "\\"), "--dry-stop", "--run-ms", "600000", *([] if o.agent_decoys else ["--no-canary"]), cwd=str(base))
    if not ag.wait("RG READY", 60):
        print("\n".join(s for _, s in ag.lines[-20:]))
        sys.exit("에이전트가 준비되지 않음")
    # 에이전트의 계산 주기와 시작이 맞물려 늘 같은 값이 나오지 않게 흔든다. 같은 seed 면 같은 만큼이다
    time.sleep(2 + random.Random(f"{name} {o.seed} {o.rate}").random())
    truth = base / "truth.jsonl"
    res: "dict[str, object]" = {"kind": kind, "name": name, "rate": o.rate, "files": o.files, "bait": bool(o.agent_decoys)}
    if kind == "attack":
        p = subprocess.Popen([sys.executable, "-m", "sim.ransim", "run", str(box), "--profile", name, "--rate", str(o.rate), "--truth", str(truth), "--seed", str(o.seed)], cwd=ROOT, env=env,
                             stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        t_end = time.time() + o.files / o.rate + 30
        while time.time() < t_end and not any(lv >= 2 for _, lv, _ in levels(ag)) and p.poll() is None:
            time.sleep(0.05)
        time.sleep(3)
        p.kill()
        p.communicate()
        rows = [json.loads(x) for x in truth.read_text(encoding="utf-8").splitlines() if x.endswith("}")]
        kills = [x["wall"] for x in rows if x["op"] == "destroy"]
        for want in (1, 2, 3):
            hit = [w for w, lv, _ in levels(ag) if lv >= want]
            res[f"loss_l{want}"] = sum(k <= hit[0] for k in kills) if hit else None
            res[f"ms_l{want}"] = hit[0] - kills[0] if hit and kills else None
        res["destroyed"] = len(kills)
    else:
        r = sim("benign", box, "--task", name, env=env)
        res["sim_rc"] = r.returncode
        if r.returncode:
            sys.exit(f"{name} 실패: " + r.stderr)
        time.sleep(5)
    lv = levels(ag)
    res["max_level"] = max([x for _, x, _ in lv], default=0)
    res["lines"] = [s for _, _, s in lv]
    ag.p.stdin.close() if ag.p.stdin else None
    ag.p.kill()
    subprocess.run(["pkill", "-f", str(base)], check=False)
    r = sim("ransim", "restore", box, env=env)
    res["restored"] = r.returncode == 0
    shutil.rmtree(base, ignore_errors=True)
    return res


def main() -> int:
    a = argparse.ArgumentParser()
    a.add_argument("exe")
    a.add_argument("--out", required=True)
    a.add_argument("--profiles", default="full_rename,head_only,copy_delete")
    a.add_argument("--benign", default="zip_make,unzip,copy_tree,bulk_delete,edit_docs")
    a.add_argument("--rate", type=float, default=20)
    a.add_argument("--files", type=int, default=240)
    a.add_argument("--decoys", type=int, default=0)
    # wine 에서는 폴더마다 뿌리로 주므로 켜면 폴더마다 미끼가 생긴다. 실제 PC 에는 드라이브 맨 위에만 있으므로 기본은 끈다.
    a.add_argument("--agent-decoys", type=int, default=0)
    a.add_argument("--seed", type=int, default=1)
    a.add_argument("--max-loss", type=int, default=25)
    o = a.parse_args()
    out = []
    for kind, names in (("attack", o.profiles), ("benign", o.benign)):
        for n in filter(None, names.split(",")):
            r = one(os.path.abspath(o.exe), kind, n, o)
            out.append(r)
            print({k: v for k, v in r.items() if k != "lines"}, flush=True)
    pathlib.Path(o.out).write_text(json.dumps(out, ensure_ascii=False, indent=1), encoding="utf-8")
    bad = [r["name"] for r in out if not r["restored"] or (r["kind"] == "attack" and (r["loss_l2"] is None or int(str(r["loss_l2"])) > o.max_loss)) or (r["kind"] == "benign" and int(str(r["max_level"])) >= 2)]
    print("실패: " + ", ".join(map(str, bad)) if bad else "끝까지 시험 통과")
    return bool(bad)


if __name__ == "__main__":
    sys.exit(main())
