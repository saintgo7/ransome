#!/usr/bin/env python3
"""공식 측정: 모의 공격과 일상 작업을 하나씩 차례로 돌려 경고 전 손실, 걸린 시간, 잘못 울린 경고를 잰다.

campaign.py <에이전트.exe> <결과.json> [--seeds 1,2,3] [--rates 2,20,100] [--only attack|benign] [--note 글]
wine 에서 둘 다 불리한 쪽으로 잰다: 공격은 미끼 없이, 일상 작업은 미끼를 켜고(꾸러미의 기본값). 공격 속도는 초당 2·20·100개다(느린 공격만 초당 1개). 여럿을 함께 돌리면 값이 흐려지므로 한 번에 하나만 돌린다.
"""
import argparse
import datetime
import hashlib
import json
import pathlib
import platform
import statistics
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "gates" / "lib"))
import e2e  # noqa: E402  # pyright: ignore[reportMissingImports]

SLOW = {"slow_1min": (1.0, 120)}


def names(mod: str) -> "list[str]":
    r = subprocess.run([sys.executable, "-m", f"sim.{mod}", "profiles" if mod == "ransim" else "--help"], cwd=ROOT, capture_output=True, text=True, check=True)
    return r.stdout.split() if mod == "ransim" else r.stdout.split("--task {", 1)[1].split("}", 1)[0].replace("\n", "").replace(" ", "").split(",")


def main() -> int:
    a = argparse.ArgumentParser()
    a.add_argument("exe")
    a.add_argument("out")
    a.add_argument("--seeds", default="1,2,3")
    a.add_argument("--rates", default="2,20,100")
    a.add_argument("--only", choices=("attack", "benign"))
    a.add_argument("--note", default="")
    o = a.parse_args()
    exe = pathlib.Path(o.exe).resolve()
    sh = lambda *c: subprocess.run(c, cwd=ROOT, capture_output=True, text=True).stdout.strip()  # noqa: E731
    rows: "list[dict[str, object]]" = []
    for seed in map(int, o.seeds.split(",")):
        for kind, mod in (("attack", "ransim"), ("benign", "benign")):
            if o.only not in (None, kind):
                continue
            for n in names(mod):
                plan = [SLOW[n]] if n in SLOW else [(float(x), 240) for x in (o.rates.split(",") if kind == "attack" else ["20"])]
                for rate, files in plan:
                    r = e2e.one(str(exe), kind, n, argparse.Namespace(files=files, seed=seed, decoys=0, agent_decoys=int(kind == "benign"), rate=rate))
                    r["seed"] = seed
                    rows.append(r)
                    print(json.dumps({k: v for k, v in r.items() if k != "lines"}, ensure_ascii=False), flush=True)
    att = [r for r in rows if r["kind"] == "attack"]
    ben = [r for r in rows if r["kind"] == "benign"]
    hit = [r for r in att if r["loss_l2"] is not None]

    def spread(rate: float, key: str) -> "dict[str, float]":
        v = [float(str(r[key])) for r in hit if r["rate"] == rate]
        if len(v) < 2:
            return {"runs": len(v), "median": v[0] if v else -1, "p95": v[0] if v else -1, "max": v[0] if v else -1}
        q = statistics.quantiles(v, n=20, method="inclusive")
        return {"runs": len(v), "median": q[9], "p95": round(q[18], 1), "max": max(v)}

    summary = {
        "attack_runs": len(att), "attack_kinds": len({r["name"] for r in att}), "warned": len(hit),
        "by_rate": {f"{rate:g}": {"files_before_warning": spread(rate, "loss_l2"), "ms_to_warning": spread(rate, "ms_l2")} for rate in sorted({float(str(r["rate"])) for r in att})},
        "missed": sorted(f"{r['name']} {r['rate']:g}/s seed {r['seed']}" for r in att if r["loss_l2"] is None),
        "benign_runs": len(ben), "benign_kinds": len({r["name"] for r in ben}),
        "benign_warned": sum(int(str(r["max_level"])) >= 2 for r in ben), "benign_asked": sum(r["max_level"] == 1 for r in ben),
        "not_restored": sum(not r["restored"] for r in rows),
    }
    pathlib.Path(o.out).write_text(json.dumps({
        "date": datetime.date.today().isoformat(), "commit": sh("git", "rev-parse", "--short", "HEAD"), "note": o.note,
        "agent_sha256": hashlib.sha256(exe.read_bytes()).hexdigest(), "agent_bytes": exe.stat().st_size,
        "where": f"wine {sh('wine', '--version')}, Linux {platform.release()}", "rule": f"공격은 미끼 없이 초당 {o.rates}개(slow_1min 은 초당 1개), 일상 작업은 미끼를 켜고. 문서 240개(120개), 시작 시각을 1초 안에서 흔듦",
        "summary": summary, "runs": rows}, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False))
    return bool(summary["benign_warned"] or summary["warned"] != summary["attack_runs"] or summary["not_restored"])


if __name__ == "__main__":
    sys.exit(main())
