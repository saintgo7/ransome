from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from model.export import _q16, _threshold, export_booster
from model.rgt import LEAF, Node, check, eval_q16, pack_model, parse


class FakeBooster:
    def __init__(self, tree: dict[str, Any]) -> None:
        self.tree = tree

    def dump_model(self, num_iteration: int | None = None) -> dict[str, Any]:
        return {"average_output": False, "tree_info": [{"tree_structure": self.tree}]}


def tiny_tree() -> dict[str, Any]:
    return {
        "split_feature": 9,
        "threshold": 3.7,
        "decision_type": "<=",
        "left_child": {"leaf_value": -1.0},
        "right_child": {
            "split_feature": 6,
            "threshold": 2.0,
            "decision_type": "<=",
            "left_child": {"leaf_value": 0.5},
            "right_child": {"leaf_value": 1.0},
        },
    }


def test_pack_parse_and_eval() -> None:
    nodes = [
        Node(9, 1, 2, 3),
        Node(LEAF, 0, 0, -100),
        Node(6, 3, 4, 2),
        Node(LEAF, 0, 0, 50),
        Node(LEAF, 0, 0, 70),
    ]
    blob = pack_model([0], nodes, 10)
    assert check(blob) == 0
    model = parse(blob)
    feat = [0] * 40
    feat[9] = 3
    assert eval_q16(model, feat) == -90
    feat[9] = 4
    feat[6] = 2
    assert eval_q16(model, feat) == 60
    feat[6] = 3
    assert eval_q16(model, feat) == 80


def test_crc_and_structure_checks() -> None:
    blob = bytearray(pack_model([0], [Node(LEAF, 0, 0, 1)], 0))
    blob[-1] ^= 0xFF
    assert check(bytes(blob)) == -4
    bad = pack_model([0, 1], [Node(LEAF, 0, 0, 1), Node(LEAF, 0, 0, 2)], 0)
    assert check(bad) == 0
    bad_bytes = bytearray(bad)
    bad_bytes[20] = 9
    assert check(bytes(bad_bytes)) == -4


def test_export_floors_thresholds_and_scales_q16(tmp_path: Path) -> None:
    path = tmp_path / "model.rgt"
    info = export_booster(FakeBooster(tiny_tree()), str(path), 2.0, 0.5)
    assert info["ntrees"] == 1
    assert info["nnodes"] == 5
    assert path.read_bytes()[:4] == b"RGT1"
    assert check(path.read_bytes()) == 0
    model = parse(path.read_bytes())
    assert model.bias_q16 == 32768
    assert model.nodes[0].value == 3
    assert model.nodes[2].value == 2
    assert model.nodes[1].value == -131072
    feat = [0] * 40
    feat[9] = 3
    assert eval_q16(model, feat) == -98304
    feat[9] = 4
    feat[6] = 3
    assert eval_q16(model, feat) == 163840


def test_export_rejects_too_deep() -> None:
    deep: dict[str, Any] = {"leaf_value": 1.0}
    for _ in range(7):
        deep = {
            "split_feature": 0,
            "threshold": 1.0,
            "decision_type": "<=",
            "left_child": deep,
            "right_child": {"leaf_value": 0.0},
        }
    with pytest.raises(ValueError, match="깊이"):
        export_booster(FakeBooster(deep), "/tmp/unused-rgt-model", 1.0, 0.0)


def test_q16_and_threshold_helpers() -> None:
    assert _threshold(3.99) == 3
    assert _threshold(-0.1) == -1
    assert _q16(1.0) == 65536
    assert _q16(-1.0) == -65536
