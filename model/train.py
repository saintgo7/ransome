"""창 표 → 가족 분할 → LightGBM → RGT1 → 패리티·측정."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
from typing import Any, Sequence

import lightgbm as lgb
import numpy as np
from sklearn.linear_model import LogisticRegression

from .cbuild import replay_binary
from .export import export_booster
from .features import (
    CONSTANT_FEATURES,
    EVERY_MS,
    FEATURE_NAMES,
    MONOTONE_UP,
    RG_NFEAT,
)
from .measure import decide, measure_runs, merge_family, per_family, summarize
from .parity import check_parity, random_vectors, real_vectors
from .probe import run_probe
from .rgt import check as rgt_check
from .split import assert_no_leak, families_of, split_families
from .table import Run, Table, build_table, load_runs


def _dedupe(runs: Sequence[Run]) -> list[Run]:
    seen: set[str] = set()
    out: list[Run] = []
    for run in runs:
        key = os.path.realpath(run.path)
        if key in seen:
            continue
        seen.add(key)
        out.append(run)
    return out


def _rows_for(
    table: Table, run_indices: Sequence[int], labeled_only: bool
) -> np.ndarray:
    if not run_indices:
        return np.empty(0, dtype=np.int64)
    rows = np.concatenate([table.rows_by_run[index] for index in run_indices])
    if labeled_only:
        rows = rows[table.y[rows] >= 0]
    return rows


def _weights(
    table: Table, rows: np.ndarray, run_indices: Sequence[int]
) -> np.ndarray:
    weight = np.zeros(len(rows), dtype=np.float64)
    row_runs = table.run_index[rows]
    for index in run_indices:
        mask = row_runs == index
        count = int(mask.sum())
        if count:
            weight[mask] = 1.0 / count
    labels = table.y[rows]
    for label in (0, 1):
        mask = labels == label
        total = float(weight[mask].sum())
        if total <= 0.0:
            raise ValueError(f"학습 이름표 {label} 가 없습니다")
        weight[mask] *= 0.5 / total
    return weight


def _platt(
    raw: np.ndarray, labels: np.ndarray, weight: np.ndarray
) -> tuple[float, float]:
    lr_cls: Any = LogisticRegression
    model = lr_cls(alpha=1.0e-6, solver="lbfgs", max_iter=1000)
    model.fit(raw.reshape(-1, 1), labels, sample_weight=weight)
    coef: Any = model.coef_
    intercept: Any = model.intercept_
    slope = float(coef[0][0])
    bias = float(intercept[0])
    if not slope > 0.0:
        raise ValueError(f"Platt 기울기가 양수가 아닙니다: {slope}")
    return slope, bias


def _constant_report(
    constants: dict[int, tuple[str, int, str]]
) -> list[dict[str, Any]]:
    return [
        {"index": index, "name": constants[index][0], "value": constants[index][1],
         "reason": constants[index][2]}
        for index in sorted(constants)
    ]


def _split_report(
    split: Any,
    train_runs: Sequence[Run],
    val_runs: Sequence[Run],
    test_runs: Sequence[Run],
) -> dict[str, Any]:
    return {
        "train_families": list(split.train_families),
        "val_families": list(split.val_families),
        "test_families": list(split.test_families),
        "train_runs": len(train_runs),
        "val_runs": len(val_runs),
        "test_runs": len(test_runs),
        "leak_check": "ok",
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python3 -m model.train")
    parser.add_argument("--runs", action="append", required=True)
    parser.add_argument("--test-runs", action="append", default=[])
    parser.add_argument("--rgfeat", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--seed", type=int, default=0)
    parser.add_argument("--quick", action="store_true")
    parser.add_argument("--trees", type=int, default=48)
    parser.add_argument("--depth", type=int, default=5)
    parser.add_argument(
        "--jobs", type=int, default=max(1, min(8, os.cpu_count() or 1))
    )
    args = parser.parse_args(argv)

    if not 1 <= args.trees <= 64:
        parser.error("--trees 는 1..64")
    if not 1 <= args.depth <= 5:
        parser.error("--depth 는 1..5")
    if not os.path.isfile(args.rgfeat):
        parser.error(f"rgfeat 가 없습니다: {args.rgfeat}")

    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    cache_dir = out_dir / ".cache" / "feat"
    build_dir = out_dir / ".bin"

    base_runs = _dedupe(load_runs(args.runs))
    extra_test = _dedupe(load_runs(args.test_runs)) if args.test_runs else []
    family_labels = families_of(_dedupe([*base_runs, *extra_test]))

    if extra_test:
        test_families = sorted({run.family for run in extra_test})
        split = split_families(
            family_labels, args.seed, test_families=test_families
        )
    else:
        split = split_families(family_labels, args.seed)
    assert_no_leak(split.train_families, split.val_families, split.test_families)

    train_set = set(split.train_families)
    val_set = set(split.val_families)
    test_set = set(split.test_families)
    train_runs = [run for run in base_runs if run.family in train_set]
    val_runs = [run for run in base_runs if run.family in val_set]
    if extra_test:
        # --test-runs 가 시험 집합이다. 같은 가족의 다른 실행은 학습·검증에서 뺀다.
        test_runs = list(extra_test)
    else:
        test_runs = [run for run in base_runs if run.family in test_set]
    if not train_runs or not val_runs or not test_runs:
        raise ValueError(
            f"분할 실행 수: train={len(train_runs)} val={len(val_runs)} "
            f"test={len(test_runs)}"
        )
    runs = _dedupe([*train_runs, *val_runs, *test_runs])

    table = build_table(
        runs, args.rgfeat, str(cache_dir), jobs=args.jobs, every_ms=EVERY_MS
    )
    index_by_key = {run.key: index for index, run in enumerate(runs)}
    train_indices = [index_by_key[run.key] for run in train_runs]
    val_indices = [index_by_key[run.key] for run in val_runs]
    test_indices = [index_by_key[run.key] for run in test_runs]

    probe = run_probe(table, train_indices)
    constants = dict(CONSTANT_FEATURES)
    for name in probe["unexplained"]:
        index = FEATURE_NAMES.index(name)
        reason = "한 특징 지름길의 실제 이유를 설명할 수 없어 고정"
        constants[index] = (name, 0, reason)
        for item in probe["flagged"]:
            if item["name"] == name:
                item["fixed"] = True
                item["explanation"] = "상수 고정: " + reason

    x = np.array(table.x, dtype=np.float64, copy=True)
    for index, entry in constants.items():
        x[:, index] = entry[1]
    y = table.y

    train_rows = _rows_for(table, train_indices, labeled_only=True)
    val_rows = _rows_for(table, val_indices, labeled_only=True)
    if len(train_rows) == 0 or len(val_rows) == 0:
        raise ValueError("학습 또는 검증 창이 없습니다")
    w_train = _weights(table, train_rows, train_indices)
    w_val = _weights(table, val_rows, val_indices)

    monotone = [0] * RG_NFEAT
    for index in MONOTONE_UP:
        if index not in constants:
            monotone[index] = 1
    params: dict[str, Any] = {
        "objective": "binary",
        "metric": "binary_logloss",
        "learning_rate": 0.1,
        "max_depth": args.depth,
        "num_leaves": 1 << args.depth,
        "min_data_in_leaf": 20 if args.quick else 50,
        "monotone_constraints": monotone,
        "monotone_constraints_method": "basic",
        "verbosity": -1,
        "seed": args.seed,
        "feature_fraction": 1.0,
        "bagging_fraction": 1.0,
        "num_threads": max(1, min(8, os.cpu_count() or 1)),
    }
    train_set_lgb = lgb.Dataset(
        x[train_rows],
        label=y[train_rows],
        weight=w_train,
        feature_name=list(FEATURE_NAMES),
    )
    val_set_lgb = lgb.Dataset(
        x[val_rows],
        label=y[val_rows],
        weight=w_val,
        reference=train_set_lgb,
        feature_name=list(FEATURE_NAMES),
    )
    booster = lgb.train(
        params,
        train_set_lgb,
        num_boost_round=args.trees,
        valid_sets=[val_set_lgb],
        valid_names=["val"],
        callbacks=[lgb.early_stopping(10 if args.quick else 20, verbose=False)],
    )
    best_iteration = int(booster.best_iteration or booster.num_trees())
    if best_iteration < 1:
        raise ValueError("학습된 나무가 없습니다")

    raw_val = np.asarray(
        booster.predict(
            x[val_rows], num_iteration=best_iteration, raw_score=True
        ),
        dtype=np.float64,
    )
    platt_a, platt_b = _platt(raw_val, y[val_rows], w_val)

    model_path = out_dir / "model.rgt"
    export_info = export_booster(
        booster,
        str(model_path),
        platt_a,
        platt_b,
        max_trees=64,
        max_depth=args.depth,
        num_iteration=best_iteration,
    )
    check_rc = rgt_check(model_path.read_bytes())
    if check_rc != 0:
        raise ValueError(f"내보낸 RGT1 검사 실패: {check_rc}")

    rng = np.random.default_rng(args.seed)
    random_count = 10_000
    real_count = 10_000
    random_vec = random_vectors(rng, random_count)
    real_vec = real_vectors(table, test_indices, rng, real_count)
    vectors = np.concatenate([random_vec, real_vec])
    parity = check_parity(str(model_path), vectors, str(build_dir))
    parity["random_vectors"] = int(len(random_vec))
    parity["real_vectors"] = int(len(real_vec))

    replay_bin = replay_binary(str(build_dir))
    test_run_objs = [runs[index] for index in test_indices]
    rules_results = measure_runs(
        test_run_objs, replay_bin, None, args.jobs, EVERY_MS
    )
    model_results = measure_runs(
        test_run_objs, replay_bin, str(model_path), args.jobs, EVERY_MS
    )
    rules_summary = summarize(rules_results)
    model_summary = summarize(model_results)
    family_rows = merge_family(
        per_family(rules_summary["runs"]), per_family(model_summary["runs"])
    )
    decision, decision_reasons = decide(rules_summary, model_summary, family_rows)

    report: dict[str, Any] = {
        "seed": args.seed,
        "quick": bool(args.quick),
        "feature_names": list(FEATURE_NAMES),
        "constant_features": _constant_report(constants),
        "monotone_constraints": {
            FEATURE_NAMES[index]: 1 for index in range(RG_NFEAT) if monotone[index]
        },
        "split": _split_report(split, train_runs, val_runs, test_runs),
        "probe": probe,
        "training": {
            "trees_requested": args.trees,
            "trees_used": int(export_info["ntrees"]),
            "depth": args.depth,
            "best_iteration": best_iteration,
            "learning_rate": 0.1,
            "class_weight": "per_run_equal_then_class_equal",
            "calibration": {
                "method": "platt_logistic",
                "a": platt_a,
                "b": platt_b,
            },
        },
        "model": export_info,
        "parity": parity,
        "rules_only": rules_summary,
        "with_model": model_summary,
        "per_family": family_rows,
        "decision": decision,
        "decision_reasons": decision_reasons,
    }
    report_path = out_dir / "report.json"
    report_path.write_text(
        json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    print(
        f"model {export_info['bytes']} bytes, "
        f"trees {export_info['ntrees']}, parity {parity['vectors']}/"
        f"{parity['mismatch']}, {decision}"
    )
    if parity["mismatch"]:
        raise ValueError(f"패리티 불일치: {parity['mismatch']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
