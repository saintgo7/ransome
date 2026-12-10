#!/usr/bin/env python3
"""아주 빠른 공격에서 경고 전에 몇 개를 잃는지 잰다. campaign.py 의 모의기는 초당 100개 남짓이 한계라 따로 둔다.

fast.py <에이전트.exe> <결과.json> [방식:초당 개수:파일 수:번 ...]
방식은 copy_delete(새 파일에 쓰고 원본 삭제), rename_first(이름부터 바꾸고 덮어씀), temp_rename(임시 파일에 쓰고 이름 바꿈).
스스로 만든 임시 폴더의 가짜 문서만 바꾼다. 미끼는 끈다. 한 번에 하나만 돌린다.
"""
import datetime
import hashlib
import json
import os
import pathlib
import random
import shutil
import statistics
import sys
import tempfile
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "gates" / "lib"))
from wine_agent import Agent  # noqa: E402  # pyright: ignore[reportMissingImports]

PLAN = ("copy_delete:280:2000:5", "copy_delete:700:3000:5", "copy_delete:2000:5000:5", "rename_first:280:2000:5", "temp_rename:280:2000:5")
NOISE = [os.urandom(3026) for _ in range(64)]


def damage(how: str, p: pathlib.Path, i: int) -> None:
    q, data = p.with_name(p.name + ".locked"), NOISE[i % 64]
    if how == "copy_delete":
        q.write_bytes(data)
        p.unlink()
    elif how == "rename_first":
        p.rename(q)
        with open(q, "r+b") as h:
            h.write(data)
    elif how == "temp_rename":
        t = p.with_name(f"{i}.tmp")
        t.write_bytes(data)
        p.unlink()
        t.rename(q)
    else:
        sys.exit(f"모르는 방식: {how}")


def once(exe: str, how: str, rate: float, files: int, seed: str) -> "dict[str, object]":
    base = pathlib.Path(tempfile.mkdtemp(prefix="rgfast"))
    try:
        (base / "rg.ini").write_text("[ransome]\npreexist_sec=1\n", encoding="utf-8")
        shutil.copy(exe, base / "rgagent.exe")
        dirs = [base / "w" / f"d{i}" for i in range(8)]
        for d in dirs:
            d.mkdir(parents=True)
        docs = [dirs[i % 8] / f"보고서_{i:04d}.docx" for i in range(files)]
        for p in docs:
            p.write_bytes(b"PK\x03\x04" + bytes(3000) + b"PK\x05\x06" + bytes(18))
        time.sleep(1.5)
        ag = Agent(str(base / "rgagent.exe"), [str(d) for d in dirs], "--ini", "Z:" + str(base / "rg.ini").replace("/", "\\"),
                   "--dry-stop", "--record-only", "--no-canary", "--run-ms", "120000", cwd=str(base))
        try:
            if not ag.wait("RG READY", 60):
                sys.exit("에이전트가 준비되지 않음")
            time.sleep(2 + random.Random(seed).random())
            t0, done = time.time(), []
            for i, p in enumerate(docs):
                damage(how, p, i)
                done.append(time.time())
                time.sleep(max(0.0, t0 + (i + 1) / rate - time.time()))
            took = time.time() - t0
            time.sleep(4)
            warned = [int(s.split("wall=")[1].split()[0]) / 1000 for _, s in ag.lines if s.startswith("RG LEVEL") and int(s.split()[2]) >= 2]
        finally:
            ag.p.kill()
            ag.p.wait()
        return {"how": how, "rate": rate, "got_rate": round(files / took), "files": files,
                "lost": sum(w <= warned[0] for w in done) if warned else None, "sec": round(warned[0] - t0, 2) if warned else None}
    finally:
        shutil.rmtree(base, ignore_errors=True)


def main() -> int:
    exe, out, plan = sys.argv[1], pathlib.Path(sys.argv[2]), sys.argv[3:] or PLAN
    rows: "list[dict[str, object]]" = []
    for job in plan:
        how, rate, files, runs = job.split(":")
        for k in range(int(runs)):
            rows.append(once(exe, how, float(rate), int(files), f"{job}{k}"))
            print(rows[-1], flush=True)
    summary = []
    for how, rate in dict.fromkeys((str(r["how"]), float(str(r["rate"]))) for r in rows):
        mine = [r for r in rows if (r["how"], r["rate"]) == (how, rate)]
        lost = [int(str(r["lost"])) for r in mine if r["lost"] is not None]
        summary.append({"how": how, "rate": rate, "runs": len(mine), "warned": len(lost), "median": statistics.median(lost) if lost else None, "max": max(lost, default=None)})
    out.write_text(json.dumps({"date": datetime.date.today().isoformat(), "agent_sha256": hashlib.sha256(pathlib.Path(exe).read_bytes()).hexdigest(),
                               "summary": summary, "runs": rows}, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False))
    return any(s["warned"] != s["runs"] for s in summary)


if __name__ == "__main__":
    sys.exit(main())
