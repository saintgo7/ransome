"""LightGBM 나무를 RGT1 정수 표로 내보낸다."""

from __future__ import annotations

import math
from pathlib import Path
from typing import Any

from .rgt import INT32_MAX, INT32_MIN, LEAF, Node, pack_model

MAX_TREES = 64
MAX_DEPTH = 5
MAX_BYTES = 50 * 1024
Q16 = 1 << 16


def _q16(value: float) -> int:
    scaled = int(round(value * Q16))
    if scaled > INT32_MAX:
        return INT32_MAX
    if scaled < INT32_MIN:
        return INT32_MIN
    return scaled


def _threshold(value: float) -> int:
    floored = math.floor(value)
    if floored > INT32_MAX:
        return INT32_MAX
    if floored < INT32_MIN:
        return INT32_MIN
    return int(floored)


def _emit(
    raw: dict[str, Any],
    nodes: list[Node],
    scale: float,
    depth: int,
    max_depth: int,
) -> int:
    index = len(nodes)
    nodes.append(Node(LEAF, 0, 0, 0))
    if "leaf_value" in raw:
        nodes[index] = Node(LEAF, 0, 0, _q16(float(raw["leaf_value"]) * scale))
        return index
    if depth >= max_depth:
        raise ValueError(f"깊이가 {max_depth} 를 넘습니다")
    if raw.get("decision_type") != "<=":
        raise ValueError(f"지원하지 않는 분기: {raw.get('decision_type')}")
    feature = int(raw["split_feature"])
    if not 0 <= feature < 40:
        raise ValueError(f"특징 번호: {feature}")
    left = _emit(raw["left_child"], nodes, scale, depth + 1, max_depth)
    right = _emit(raw["right_child"], nodes, scale, depth + 1, max_depth)
    nodes[index] = Node(
        feature,
        left,
        right,
        _threshold(float(raw["threshold"])),
    )
    return index


def export_booster(
    booster: Any,
    path: str,
    platt_a: float,
    platt_b: float,
    max_trees: int = MAX_TREES,
    max_depth: int = MAX_DEPTH,
    max_bytes: int = MAX_BYTES,
    num_iteration: int | None = None,
) -> dict[str, Any]:
    if platt_a <= 0.0:
        raise ValueError("Platt 기울기는 양수여야 합니다")
    if num_iteration is None:
        dump = booster.dump_model()
    else:
        dump = booster.dump_model(num_iteration=num_iteration)
    if dump.get("average_output"):
        raise ValueError("average_output 모델은 지원하지 않습니다")
    trees = dump.get("tree_info", [])
    if not 1 <= len(trees) <= max_trees:
        raise ValueError(f"나무 수: {len(trees)}")
    if max_trees > MAX_TREES or max_depth > MAX_DEPTH:
        raise ValueError("제품 제한을 넘는 내보내기 요청")

    roots: list[int] = []
    nodes: list[Node] = []
    for tree in trees:
        roots.append(_emit(tree["tree_structure"], nodes, platt_a, 0, max_depth))
    bias = _q16(platt_b)
    blob = pack_model(roots, nodes, bias, nfeat=40)
    if len(blob) > max_bytes:
        raise ValueError(f"RGT1 크기: {len(blob)}")

    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(blob)
    return {
        "path": str(target),
        "bytes": len(blob),
        "ntrees": len(roots),
        "nnodes": len(nodes),
        "depth": max_depth,
        "bias_q16": bias,
        "platt_a": platt_a,
        "platt_b": platt_b,
    }
