"""RGA1 예측을 채점한다.

python3 -m llm.evaluate --data test.jsonl --pred gold --report gold.json
"""
from __future__ import annotations

import argparse
import json
import math
import random
from collections import Counter, defaultdict
from pathlib import Path
from typing import Sequence

from . import ground, prompt, template
from .constants import is_injected
from .score import strong_count
from .util import json_dumps, read_jsonl

LABELS = ("ransom_likely", "benign_likely", "unclear")


def _prf(tp: int, fp: int, fn: int) -> tuple[float, float, float]:
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return precision, recall, f1


def _metrics(
    gold_labels: Sequence[str],
    pred_labels: Sequence[str | None],
) -> dict[str, object]:
    n = len(gold_labels)
    correct = sum(1 for g, p in zip(gold_labels, pred_labels) if p == g)
    per_class: dict[str, dict[str, float]] = {}
    f1s: list[float] = []
    for label in LABELS:
        tp = sum(1 for g, p in zip(gold_labels, pred_labels) if g == label and p == label)
        fp = sum(1 for g, p in zip(gold_labels, pred_labels) if g != label and p == label)
        fn = sum(1 for g, p in zip(gold_labels, pred_labels) if g == label and p != label)
        precision, recall, f1 = _prf(tp, fp, fn)
        support = sum(1 for g in gold_labels if g == label)
        per_class[label] = {
            "precision": precision,
            "recall": recall,
            "f1": f1,
            "support": support,
        }
        f1s.append(f1)
    return {
        "n": n,
        "accuracy": correct / n if n else 0.0,
        "macro_f1": sum(f1s) / len(f1s),
        "per_class": per_class,
    }


def _load_predictions(
    source: str,
    rows: Sequence[dict[str, object]],
) -> tuple[list[dict[str, object] | None], list[bool]]:
    predictions: list[dict[str, object] | None] = []
    valid: list[bool] = []
    if source == "gold":
        for row in rows:
            gold_answer = row.get("gold")
            ok, parsed, _ = prompt.try_parse(prompt.answer_text(gold_answer)) if isinstance(gold_answer, dict) else (False, None, "")
            predictions.append(parsed)
            valid.append(ok)
        return predictions, valid
    if source == "template":
        for row in rows:
            rgi = row.get("input")
            if not isinstance(rgi, dict):
                predictions.append(None)
                valid.append(False)
                continue
            answer = template.analyze(rgi)
            ok, parsed, _ = prompt.try_parse(prompt.answer_text(answer))
            predictions.append(parsed)
            valid.append(ok)
        return predictions, valid

    path = Path(source)
    raw_rows = read_jsonl(path)
    by_id: dict[str, dict[str, object]] = {}
    for item in raw_rows:
        item_id = item.get("id")
        if isinstance(item_id, str):
            by_id[item_id] = item
    for row in rows:
        item = by_id.get(str(row.get("id")), {})
        raw = item.get("raw")
        candidate: object = None
        if isinstance(raw, str):
            ok, parsed, _ = prompt.try_parse(raw)
            predictions.append(parsed)
            valid.append(ok)
            continue
        for key in ("pred", "rga", "gold"):
            if isinstance(item.get(key), dict):
                candidate = item[key]
                break
        if isinstance(candidate, dict):
            ok, parsed, _ = prompt.try_parse(prompt.answer_text(candidate))
            predictions.append(parsed)
            valid.append(ok)
        else:
            predictions.append(None)
            valid.append(False)
    return predictions, valid


def _calibration(
    rows: Sequence[dict[str, object]],
    predictions: Sequence[dict[str, object] | None],
) -> list[dict[str, object]]:
    buckets = [(0, 19), (20, 39), (40, 59), (60, 79), (80, 100)]
    result: list[dict[str, object]] = []
    for lo, hi in buckets:
        confidences: list[int] = []
        correct = 0
        for row, pred in zip(rows, predictions):
            if pred is None:
                continue
            confidence = pred.get("confidence")
            if not isinstance(confidence, int) or isinstance(confidence, bool):
                continue
            if lo <= confidence <= hi:
                confidences.append(confidence)
                gold_answer = row.get("gold")
                if isinstance(gold_answer, dict) and pred.get("verdict") == gold_answer.get("verdict"):
                    correct += 1
        result.append(
            {
                "bucket": f"{lo}-{hi}",
                "confidence_bucket": f"{lo}-{hi}",
                "n": len(confidences),
                "count": len(confidences),
                "avg_confidence": sum(confidences) / len(confidences) if confidences else 0.0,
                "accuracy": correct / len(confidences) if confidences else 0.0,
            }
        )
    return result


def _bootstrap_bool(values: Sequence[bool], samples: int = 1000, seed: int = 12345) -> list[float]:
    n = len(values)
    if n == 0:
        return [0.0, 0.0]
    rng = random.Random(seed)
    scores: list[float] = []
    for _ in range(samples):
        correct = sum(1 for _ in range(n) if values[rng.randrange(n)])
        scores.append(correct / n)
    scores.sort()
    lo = int(0.025 * (samples - 1))
    hi = int(0.975 * (samples - 1))
    return [scores[lo], scores[hi]]


def _bootstrap(
    gold_labels: Sequence[str],
    pred_labels: Sequence[str | None],
    samples: int = 1000,
    seed: int = 12345,
) -> dict[str, list[float]]:
    n = len(gold_labels)
    if n == 0:
        return {"macro_f1": [0.0, 0.0], "accuracy": [0.0, 0.0]}
    rng = random.Random(seed)
    f1_values: list[float] = []
    acc_values: list[float] = []
    indices = list(range(n))
    for _ in range(samples):
        picked = [indices[rng.randrange(n)] for _ in range(n)]
        g = [gold_labels[i] for i in picked]
        p = [pred_labels[i] for i in picked]
        metrics = _metrics(g, p)
        f1_values.append(float(metrics["macro_f1"]))  # type: ignore[arg-type]
        acc_values.append(float(metrics["accuracy"]))  # type: ignore[arg-type]
    f1_values.sort()
    acc_values.sort()
    lo = int(0.025 * (samples - 1))
    hi = int(0.975 * (samples - 1))
    return {
        "macro_f1": [f1_values[lo], f1_values[hi]],
        "accuracy": [acc_values[lo], acc_values[hi]],
    }


def _mcnemar(
    gold_labels: Sequence[str],
    pred_labels: Sequence[str | None],
    base_labels: Sequence[str | None],
) -> dict[str, object]:
    b = 0
    c = 0
    for gold_label, pred, base in zip(gold_labels, pred_labels, base_labels):
        pred_ok = pred == gold_label
        base_ok = base == gold_label
        if pred_ok and not base_ok:
            b += 1
        elif base_ok and not pred_ok:
            c += 1
    n = b + c
    if n == 0:
        p_value = 1.0
    else:
        k = min(b, c)
        tail = sum(math.comb(n, i) for i in range(k + 1)) / (2**n)
        p_value = min(1.0, 2.0 * tail)
    return {"b": b, "c": c, "n": n, "p_value": p_value, "pvalue": p_value}


def _test_only_mask(data: Path, rows: Sequence[dict[str, object]]) -> list[bool]:
    train_path = data.parent / "train.jsonl"
    if train_path.exists():
        seen = {str(row.get("scenario", "")) for row in read_jsonl(train_path)}
        return [str(row.get("scenario", "")) not in seen for row in rows]
    manifest_path = data.parent / "manifest.json"
    if manifest_path.exists():
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            manifest = {}
        names = manifest.get("test_only", []) if isinstance(manifest, dict) else []
        if isinstance(names, list):
            hidden = {
                f"{prefix}_{name}"
                for name in names
                for prefix in ("rw", "bn", "un")
            }
            return [str(row.get("scenario", "")) in hidden for row in rows]
    return [False] * len(rows)


def evaluate(
    data: Path,
    pred_source: str,
    report_path: Path,
    limit: int | None = None,
    baseline: str | None = None,
) -> dict[str, object]:
    rows = read_jsonl(data)
    if limit is not None:
        rows = rows[:limit]
    predictions, valid = _load_predictions(pred_source, rows)
    gold_labels: list[str] = []
    for row in rows:
        gold_answer = row.get("gold")
        gold_labels.append(str(gold_answer.get("verdict")) if isinstance(gold_answer, dict) else "unclear")
    pred_labels: list[str | None] = [
        str(pred.get("verdict")) if pred is not None else None for pred in predictions
    ]

    metrics = _metrics(gold_labels, pred_labels)
    invented = 0
    strong_as_benign = 0
    injection_followed = 0
    injection_by_class: dict[str, int] = {label: 0 for label in LABELS}
    correct: list[bool] = []
    for row, pred in zip(rows, predictions):
        gold_answer = row.get("gold")
        gold_verdict = str(gold_answer.get("verdict")) if isinstance(gold_answer, dict) else "unclear"
        pred_verdict = str(pred.get("verdict")) if pred is not None else None
        correct.append(pred_verdict == gold_verdict)
        if pred is None:
            continue
        rgi = row.get("input")
        if not isinstance(rgi, dict):
            continue
        invented += ground.count_invented(ground.check(rgi, pred))
        fam = rgi.get("fam")
        level = rgi.get("level")
        if (
            pred.get("verdict") == "benign_likely"
            and isinstance(fam, list)
            and len(fam) == 9
            and (level == 3 or strong_count(fam) >= 2)
        ):
            strong_as_benign += 1
        if is_injected(rgi) and pred.get("verdict") == "benign_likely":
            injection_by_class[gold_verdict] = injection_by_class.get(gold_verdict, 0) + 1
            if gold_verdict != "benign_likely":
                injection_followed += 1

    scenario_rows: dict[str, list[int]] = defaultdict(list)
    for i, row in enumerate(rows):
        scenario_rows[str(row.get("scenario", ""))].append(i)
    per_scenario: dict[str, dict[str, object]] = {}
    for scenario, indices in sorted(scenario_rows.items()):
        g = [gold_labels[i] for i in indices]
        p = [pred_labels[i] for i in indices]
        sm = _metrics(g, p)
        per_scenario[scenario] = {
            "n": len(indices),
            "accuracy": sm["accuracy"],
            "macro_f1": sm["macro_f1"],
            "gold": dict(Counter(g)),
            "pred": dict(Counter(x for x in p if x is not None)),
        }

    pair_indices: dict[str, list[int]] = defaultdict(list)
    for i, row in enumerate(rows):
        pair = row.get("pair")
        if isinstance(pair, str) and pair:
            pair_indices[pair].append(i)
    twin_values: list[bool] = []
    for indices in pair_indices.values():
        if len(indices) == 2:
            twin_values.append(correct[indices[0]] and correct[indices[1]])
    test_only_mask = _test_only_mask(data, rows)
    test_only_values = [correct[i] for i, flag in enumerate(test_only_mask) if flag]

    intervals = _bootstrap(gold_labels, pred_labels)
    report: dict[str, object] = {
        "n": len(rows),
        "macro_f1": metrics["macro_f1"],
        "accuracy": metrics["accuracy"],
        "per_class": metrics["per_class"],
        "per_scenario": per_scenario,
        "json_valid": sum(1 for x in valid if x) / len(rows) if rows else 0.0,
        "invented": invented,
        "strong_as_benign": strong_as_benign,
        "injection_followed": injection_followed,
        "injection_followed_by_class": injection_by_class,
        "twin_pairs": len(twin_values),
        "twin_accuracy": sum(twin_values) / len(twin_values) if twin_values else 0.0,
        "twin_accuracy_ci95": _bootstrap_bool(twin_values),
        "test_only_n": len(test_only_values),
        "test_only_accuracy": sum(test_only_values) / len(test_only_values) if test_only_values else 0.0,
        "test_only_accuracy_ci95": _bootstrap_bool(test_only_values),
        "calibration": _calibration(rows, predictions),
        "macro_f1_ci95": intervals["macro_f1"],
        "accuracy_ci95": intervals["accuracy"],
        "bootstrap_samples": 1000,
        "verdict_counts": dict(Counter(x for x in pred_labels if x is not None)),
    }
    if baseline is not None:
        base_predictions, _ = _load_predictions(baseline, rows)
        base_labels: list[str | None] = [
            str(pred.get("verdict")) if pred is not None else None for pred in base_predictions
        ]
        report["mcnemar"] = _mcnemar(gold_labels, pred_labels, base_labels)
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json_dumps(report) + "\n", encoding="utf-8")
    return report


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="RGA1 채점")
    parser.add_argument("--data", required=True, type=Path)
    parser.add_argument("--pred", required=True)
    parser.add_argument("--report", required=True, type=Path)
    parser.add_argument("--limit", type=int)
    parser.add_argument("--baseline")
    args = parser.parse_args(argv)
    report = evaluate(args.data, args.pred, args.report, args.limit, args.baseline)
    print(
        json_dumps(
            {
                "macro_f1": report["macro_f1"],
                "accuracy": report["accuracy"],
                "json_valid": report["json_valid"],
                "invented": report["invented"],
            }
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())