#!/usr/bin/env python3
"""사람이 미끼 파일까지 한꺼번에 옮기거나 이름을 바꿀 때 에이전트가 어떻게 하는지 잰다.

sweep.py <에이전트.exe> <결과.json> [--seeds 1,2,3]
sim/benign.py 의 일상 작업은 자기가 만든 파일만 다루므로 미끼를 건드리지 않는다. 그 빈 곳을 채운다.
미끼 점수는 10분 동안 남는다. 그래서 미끼를 옮긴 뒤 질문에 답하지 않고 일상 작업을 이어서 하는 경우(then_*)도 잰다.
실제 PC 처럼 맨 위 폴더에만 미끼를 둔다: 아래 폴더는 에이전트가 뜨는 동안 읽기 전용으로 두어 미끼를 건너뛰게 한다.
"""
import argparse
import hashlib
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "gates" / "lib"))
import campaign  # noqa: E402
import e2e  # noqa: E402  # pyright: ignore[reportMissingImports]
from wine_agent import Agent  # noqa: E402  # pyright: ignore[reportMissingImports]

BAIT = ("!000_예산.xlsx", "힣_보관.docx")
GAP = 0.01  # 1초에 100개쯤


def files(top: pathlib.Path, deep: bool) -> "list[pathlib.Path]":
    return sorted(p for p in (top.rglob("*") if deep else top.iterdir()) if p.is_file())


def rename(paths: "list[pathlib.Path]") -> int:
    for i, p in enumerate(paths, 1):
        p.rename(p.with_name(f"2026 정리 ({i}){p.suffix}"))
        time.sleep(GAP)
    return len(paths)


def move_all(top: pathlib.Path) -> int:
    dest, items = top / "옛 자료", sorted(top.iterdir())
    dest.mkdir()
    for p in items:
        p.rename(dest / p.name)
        time.sleep(GAP)
    return len(items)


def delete_all(top: pathlib.Path) -> int:
    paths = files(top, True)
    for p in paths:
        p.unlink()
        time.sleep(GAP)
    return len(paths)


ACTS = {
    "rename_top": ("맨 위 폴더의 파일을 모두 골라 이름 바꾸기", lambda t: rename(files(t, False))),
    "rename_all": ("이름 바꾸기 도구로 아래 폴더까지 모두 바꾸기", lambda t: rename(files(t, True))),
    "move_all": ("맨 위 폴더의 모든 것을 새 폴더로 옮기기", move_all),
    "delete_all": ("모든 파일을 지우기", delete_all),
    "rename_bait": ("미끼 하나만 이름 바꾸기", lambda t: rename([t / BAIT[0]])),
    "delete_bait": ("미끼 둘만 지우기", lambda t: [(t / b).unlink() for b in BAIT] and 2),
}


def one(exe: str, name: str, seed: int, task: str = "") -> "dict[str, object]":
    base = pathlib.Path(tempfile.mkdtemp(prefix="rgsweep"))
    top = base / "a" / "b" / "내 문서"
    top.parent.mkdir(parents=True)
    env = dict(os.environ, RG_SIM_REGISTRY=str(base / "reg.json"))
    r = e2e.sim("ransim", "init", top, "--files", 240, "--dirs", 8, "--seed", seed, env=env)
    if r.returncode:
        sys.exit("init 실패: " + r.stderr)
    before = {"unzip": "zip_make", "bulk_delete": "copy_tree"}.get(task)
    if before and e2e.sim("benign", top, "--task", before, env=env).returncode:
        sys.exit(f"{before} 실패")
    subs = [p for p in sorted(top.rglob("*")) if p.is_dir()]
    for k, p in enumerate(q for q in files(top, True) if q.parent != top):  # 맨 위에도 문서가 있게 넷 가운데 하나를 올린다
        if not task and k % 4 == 0 and not (top / p.name).exists():
            p.rename(top / p.name)
    ini = base / "rg.ini"
    ini.write_text("[ransome]\npreexist_sec=1\ncontact_name=전산 담당\ncontact_phone=031-000-0000\n" + e2e.INI.get(task, ""), encoding="utf-8")
    time.sleep(1.5)
    for d in subs:
        d.chmod(0o555)
    ag = Agent(exe, [str(top), *map(str, subs)][:32], "--ini", "Z:" + str(ini).replace("/", "\\"), "--dry-stop", "--run-ms", "600000", cwd=str(base))
    ready = ag.wait("RG READY", 60)
    for d in subs:
        d.chmod(0o755)
    bait = [str(p.relative_to(top)) for p in files(top, True) if p.name in BAIT]
    if not ready or sorted(bait) != sorted(BAIT):
        sys.exit(f"준비되지 않았거나 미끼 자리가 다름: {bait}")
    time.sleep(2 + seed / 4)
    if task:
        (top / "옛 자료").mkdir()
        n = sum(bool((top / b).rename(top / "옛 자료" / b)) for b in BAIT)
        time.sleep(3)
        r = e2e.sim("benign", top, "--task", task, env=env)
        if r.returncode:
            sys.exit(f"{task} 실패: " + r.stderr)
    else:
        n = ACTS[name][1](top)
    time.sleep(6)
    lv = e2e.levels(ag)
    if ag.p.stdin:
        ag.p.stdin.close()
    ag.p.kill()
    subprocess.run(["pkill", "-f", str(base)], check=False)
    shutil.rmtree(base, ignore_errors=True)
    return {"name": name, "seed": seed, "touched": n, "max_level": max([x for _, x, _ in lv], default=0), "lines": [s for _, _, s in lv]}


def main() -> int:
    a = argparse.ArgumentParser()
    a.add_argument("exe")
    a.add_argument("out")
    a.add_argument("--seeds", default="1,2,3")
    a.add_argument("--only", default="")
    o = a.parse_args()
    rows = []
    what = {n: w for n, (w, _) in ACTS.items()} | {f"then_{t}": f"미끼 둘을 옮기고 질문에 답하지 않은 채 이어서 {t}" for t in campaign.names("benign")}
    for name in (o.only.split(",") if o.only else what):
        for seed in map(int, o.seeds.split(",")):
            rows.append(one(os.path.abspath(o.exe), name, seed, name[5:] if name.startswith("then_") else ""))
            print(json.dumps(rows[-1], ensure_ascii=False), flush=True)
    by = {n: [r["max_level"] for r in rows if r["name"] == n] for n in what}
    pathlib.Path(o.out).write_text(json.dumps({
        "date": time.strftime("%Y-%m-%d"), "agent_sha256": hashlib.sha256(pathlib.Path(o.exe).read_bytes()).hexdigest(),
        "rule": "문서 240개, 폴더 8개. 미끼는 맨 위 폴더에만 둘. 사람이 1초에 100개쯤 바꾸는 흉내. 0 조용함, 1 작은 창 질문, 2 경고, 3 위험",
        "summary": [{"name": n, "what": what[n], "max_level": v} for n, v in by.items() if v], "runs": rows}, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
