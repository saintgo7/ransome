"""시험 실행을 실제 C 탐지기로 재생해 손실과 오탐을 잰다."""

from __future__ import annotations

import argparse
import json
import os
import re
import statistics
import subprocess
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Sequence

import numpy as np

from .cbuild import replay_binary
from .table import Run, load_runs

END_RE = re.compile(
    r"END first2=(-?\d+) max_level=(\d+) records=(\d+)"
)


def replay_once(
    binary: str,
    rgl_path: str,
    model_path: str | None = None,
    every_ms: int = 250,
) -> tuple[int | None, int, int]:
    cmd = [binary, rgl_path, "--every-ms", str(every_ms)]
    if model_path is not None:
        cmd += ["--model", model_path]
    proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if proc.returncode != 0:
        raise RuntimeError(f"재생 실패: {rgl_path}: {proc.stderr.strip()}")
    match = END_RE.search(proc.stdout)
    if match is None:
        raise RuntimeError(f"재생 출력을 읽을 수 없습니다: {proc.stdout!r}")
    first2 = int(match.group(1))
    return (None if first2 < 0 else first2), int(match.group(2)), int(match.group(3))


def _result_for_run(
    binary: str,
    run: Run,
    model_path: str | None,
    every_ms: int,
) -> dict[str, Any]:
    first2, max_level, records = replay_once(binary, run.path, model_path, every_ms)
    result: dict[str, Any] = {
        "run": run.run,
        "key": run.key,
        "family": run.family,
        "label": run.label,
        "max_level": max_level,
        "records": records,
        "first2_ms": first2,
    }
    if run.label == 1:
        if first2 is None:
            result["loss"] = len(run.destroy_ms)
            result["time_ms"] = None
            result["missed"] = True
        else:
            result["loss"] = sum(1 for t in run.destroy_ms if t < first2)
            result["time_ms"] = first2
            result["missed"] = False
    else:
        result["loss"] = None
        result["time_ms"] = first2
        result["missed"] = None
    return result


def measure_runs(
    runs: Sequence[Run],
    binary: str,
    model_path: str | None = None,
    jobs: int = 1,
    every_ms: int = 250,
) -> list[dict[str, Any]]:
    if jobs > 1 and len(runs) > 1:
        with ThreadPoolExecutor(max_workers=jobs) as pool:
            futures = [
                pool.submit(_result_for_run, binary, run, model_path, every_ms)
                for run in runs
            ]
            return [future.result() for future in futures]
    return [_result_for_run(binary, run, model_path, every_ms) for run in runs]


def _median(values: Sequence[int]) -> float:
    return float(statistics.median(values)) if values else 0.0


def _p90(values: Sequence[int]) -> float:
    return float(np.percentile(np.asarray(values, dtype=np.float64), 90)) if values else 0.0


def summarize(results: Sequence[dict[str, Any]]) -> dict[str, Any]:
    attack = [r for r in results if r["label"] == 1]
    benign = [r for r in results if r["label"] == 0]
    losses = [int(r["loss"]) for r in attack]
    histogram = {str(level): 0 for level in range(4)}
    for run in benign:
        level = int(run["max_level"])
        histogram[str(level)] = histogram.get(str(level), 0) + 1
    level1 = sum(1 for r in benign if int(r["max_level"]) >= 1)
    level2 = sum(1 for r in benign if int(r["max_level"]) >= 2)
    return {
        "loss_median": _median(losses),
        "loss_p90": _p90(losses),
        "missed": sum(1 for r in attack if r["missed"]),
        "attack_runs": len(attack),
        "benign_runs": len(benign),
        "benign_max_level": histogram,
        "ordinary_level1": level1,
        "ordinary_level2": level2,
        "benign_level1": level1,
        "benign_level2": level2,
        "runs": list(results),
    }


def per_family(results: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
    families = sorted({str(r["family"]) for r in results})
    table: list[dict[str, Any]] = []
    for family in families:
        rows = [r for r in results if r["family"] == family]
        label = int(rows[0]["label"])
        entry: dict[str, Any] = {
            "family": family,
            "label": label,
            "runs": len(rows),
            "unseen": True,
        }
        if label == 1:
            losses = [int(r["loss"]) for r in rows]
            entry.update(
                loss_median=_median(losses),
                loss_p90=_p90(losses),
                missed=sum(1 for r in rows if r["missed"]),
                ordinary_level1=0,
                ordinary_level2=0,
            )
        else:
            entry.update(
                loss_median=0.0,
                loss_p90=0.0,
                missed=0,
                ordinary_level1=sum(1 for r in rows if int(r["max_level"]) >= 1),
                ordinary_level2=sum(1 for r in rows if int(r["max_level"]) >= 2),
            )
        table.append(entry)
    return table


def decide(
    rules_only: dict[str, Any],
    with_model: dict[str, Any],
    family_rows: Sequence[dict[str, Any]],
) -> tuple[str, dict[str, Any]]:
    level2_ok = int(with_model["ordinary_level2"]) <= int(rules_only["ordinary_level2"])
    improved: list[str] = []
    for row in family_rows:
        if int(row["label"]) != 1:
            continue
        before = float(row.get("rules_loss_median", 0.0))
        after = float(row.get("model_loss_median", 0.0))
        if before > 0.0 and after <= before * 0.8:
            improved.append(str(row["family"]))
    loss_ok = len(improved) >= 2
    base_level1 = int(rules_only["ordinary_level1"])
    level1_ok = base_level1 > 0 and int(with_model["ordinary_level1"]) <= base_level1 * 0.7
    adopt = level2_ok and (loss_ok or level1_ok)
    reasons = {
        "ordinary_level2_not_increased": level2_ok,
        "families_with_20pct_loss_drop": improved,
        "loss_drop_ok": loss_ok,
        "ordinary_level1_drop_ok": level1_ok,
        "rules_ordinary_level1": base_level1,
        "model_ordinary_level1": int(with_model["ordinary_level1"]),
    }
    return ("adopt" if adopt else "ship without model"), reasons


def merge_family(
    rules_rows: Sequence[dict[str, Any]], model_rows: Sequence[dict[str, Any]]
) -> list[dict[str, Any]]:
    by_family = {str(row["family"]): dict(row) for row in rules_rows}
    for row in model_rows:
        target = by_family.setdefault(str(row["family"]), dict(row))
        target["model_loss_median"] = row["loss_median"]
        target["model_loss_p90"] = row["loss_p90"]
        target["model_missed"] = row["missed"]
        target["model_ordinary_level1"] = row["ordinary_level1"]
        target["model_ordinary_level2"] = row["ordinary_level2"]
    for row in by_family.values():
        row.setdefault("model_loss_median", 0.0)
        row.setdefault("model_loss_p90", 0.0)
        row.setdefault("model_missed", 0)
        row.setdefault("model_ordinary_level1", 0)
        row.setdefault("model_ordinary_level2", 0)
        row["rules_loss_median"] = row.get("loss_median", 0.0)
        row["rules_loss_p90"] = row.get("loss_p90", 0.0)
        row["rules_missed"] = row.get("missed", 0)
        row["rules_ordinary_level1"] = row.get("ordinary_level1", 0)
        row["rules_ordinary_level2"] = row.get("ordinary_level2", 0)
    return [by_family[name] for name in sorted(by_family)]


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python3 -m model.measure")
    parser.add_argument("--runs", action="append", required=True)
    parser.add_argument("--model")
    parser.add_argument("--out")
    parser.add_argument("--build")
    parser.add_argument("--jobs", type=int, default=max(1, min(8, os.cpu_count() or 1)))
    parser.add_argument("--every-ms", type=int, default=250)
    args = parser.parse_args(argv)

    runs = load_runs(args.runs)
    build = args.build or os.path.join(tempfile.gettempdir(), "rgbuild", "model")
    binary = replay_binary(build)
    rules = summarize(measure_runs(runs, binary, None, args.jobs, args.every_ms))
    report: dict[str, Any] = {"rules_only": rules}
    if args.model:
        model = summarize(measure_runs(runs, binary, args.model, args.jobs, args.every_ms))
        families = merge_family(per_family(rules["runs"]), per_family(model["runs"]))
        decision, reasons = decide(rules, model, families)
        report["with_model"] = model
        report["per_family"] = families
        report["decision"] = decision
        report["decision_reasons"] = reasons
    text = json.dumps(report, ensure_ascii=False, indent=2)
    if args.out:
        Path(args.out).write_text(text + "\n", encoding="utf-8")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
