from __future__ import annotations

import numpy as np

from model.probe import run_probe
from model.table import Run, Table


def test_probe_flags_single_feature_separators() -> None:
    runs = [
        Run("a0", "a0", "0", "attack_a", 1, (1,), 10),
        Run("a1", "a1", "1", "attack_b", 1, (1,), 10),
        Run("b0", "b0", "2", "benign_a", 0, (), 10),
        Run("b1", "b1", "3", "benign_b", 0, (), 10),
    ]
    x = np.zeros((8, 40), dtype=np.int32)
    for row in range(8):
        x[row, 1] = 5
    x[:4, 0] = 10
    x[4:, 0] = 0
    x[:4, 2] = 0
    x[4:, 2] = 10
    x[:4, 31] = 7
    x[4:, 31] = 0
    table = Table(
        t_ms=np.arange(8, dtype=np.int64),
        x=x,
        y=np.array([1, 1, 1, 1, 0, 0, 0, 0], dtype=np.int8),
        run_index=np.repeat(np.arange(4, dtype=np.int32), 2),
        runs=runs,
        rows_by_run=[np.array([0, 1]), np.array([2, 3]), np.array([4, 5]), np.array([6, 7])],
    )
    report = run_probe(table, [0, 1, 2, 3])
    flagged = {item["name"]: item for item in report["flagged"]}
    assert "mod_doc_10" in flagged
    assert flagged["mod_doc_10"]["direction"] == 1
    assert "create_60" in flagged
    assert flagged["create_60"]["direction"] == -1
    assert flagged["susp_wr_kbps"]["fixed"] is True
    assert "susp_wr_kbps" not in report["unexplained"]
    assert "mod_doc_60" not in flagged
