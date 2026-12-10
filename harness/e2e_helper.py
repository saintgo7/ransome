#!/usr/bin/env python3
"""e2e_wine.sh 의 본체: sim.ransim 으로 모래상자를 만들고 wine 에이전트를 본다."""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "gates", "lib"))
from wine_agent import Agent  # type: ignore  # noqa: E402

LEVEL_RE = re.compile(r"^RG LEVEL ([0-3]) wall=(\d+)")


def run_sim(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "sim.ransim", *args],
        cwd=ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )


def sandbox_roots(sandbox: str) -> list[str]:
    roots: list[str] = []
    for base, dirs, _ in os.walk(sandbox):
        dirs.sort()
        roots.append(base)
    return roots


def read_truth(path: str) -> list[tuple[int, str]]:
    out: list[tuple[int, str]] = []
    try:
        with open(path, encoding="utf-8") as f:
            for line in f:
                try:
                    obj = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if not isinstance(obj, dict):
                    continue
                wall = obj.get("wall")
                op = obj.get("op")
                if isinstance(wall, int) and isinstance(op, str):
                    out.append((wall, op))
    except OSError:
        return []
    return out


def level_lines(agent: Agent, start: int = 0) -> list[tuple[int, int]]:
    found: list[tuple[int, int]] = []
    for _, line in list(agent.lines)[start:]:
        m = LEVEL_RE.match(line)
        if m:
            found.append((int(m.group(1)), int(m.group(2))))
    return found


def main() -> int:
    if len(sys.argv) != 5:
        print("usage: e2e_helper.py <exe> <profile> <rate> <tmp>", file=sys.stderr)
        return 2
    exe, profile, rate, tmp = sys.argv[1:5]
    sandbox = os.path.join(tmp, "sandbox")
    os.makedirs(tmp, exist_ok=True)

    init = run_sim("init", sandbox)
    if init.returncode != 0:
        sys.stderr.write(init.stdout + init.stderr)
        return 1

    agent = Agent(exe, sandbox_roots(sandbox), "--run-ms", "600000", cwd=tmp)
    rc = 0
    try:
        if agent.wait("RG READY", 60) is None:
            print("E2E: RG READY 없음", file=sys.stderr)
            return 1
        truth_path = os.path.join(tmp, "truth.jsonl")
        level_start = len(agent.lines)
        run = run_sim(
            "run", sandbox, "--profile", profile, "--rate", rate,
            "--truth", truth_path,
        )
        if run.returncode != 0:
            sys.stderr.write(run.stdout + run.stderr)
            return 1

        deadline = time.time() + 30.0
        levels = level_lines(agent, level_start)
        seen_level2_at: float | None = None
        while time.time() < deadline:
            if any(lv >= 2 for lv, _ in levels):
                if seen_level2_at is None:
                    seen_level2_at = time.time()
                elif time.time() - seen_level2_at >= 2.0:
                    break
            time.sleep(0.05)
            levels = level_lines(agent, level_start)
        levels = level_lines(agent, level_start)

        truth = read_truth(truth_path)
        destroys = [wall for wall, op in truth if op == "destroy"]
        first_destroy = min(destroys) if destroys else None
        first_level2 = next((wall for lv, wall in levels if lv >= 2), None)
        max_level = max((lv for lv, _ in levels), default=0)

        if first_level2 is None or first_destroy is None:
            level2_ms = -1
            loss = len(destroys)
        else:
            level2_ms = max(0, first_level2 - first_destroy)
            loss = sum(1 for wall in destroys if wall < first_level2)
        print(
            f"E2E profile={profile} rate={rate} level2_ms={level2_ms} "
            f"loss={loss} max_level={max_level}"
        )
    finally:
        agent.p.kill()
        agent.close(5)
        restored = run_sim("restore", sandbox)
        if restored.returncode != 0:
            sys.stderr.write(restored.stdout + restored.stderr)
            rc = 1
    return rc


if __name__ == "__main__":
    sys.exit(main())
