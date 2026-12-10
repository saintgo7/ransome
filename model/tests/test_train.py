from __future__ import annotations

import numpy as np

from model.table import Run, Table
from model.train import _dedupe, _weights


def test_weights_equalize_runs_then_classes() -> None:
    runs = [
        Run("a", "a", "0", "a", 0, (), 0),
        Run("b", "b", "1", "b", 0, (), 0),
        Run("c", "c", "2", "c", 1, (1,), 2),
    ]
    table = Table(
        t_ms=np.arange(8, dtype=np.int64),
        x=np.zeros((8, 40), dtype=np.int32),
        y=np.array([0, 0, 0, 0, 0, 0, 1, 1], dtype=np.int8),
        run_index=np.array([0, 0, 0, 0, 1, 1, 2, 2], dtype=np.int32),
        runs=runs,
        rows_by_run=[np.array([0, 1, 2, 3]), np.array([4, 5]), np.array([6, 7])],
    )
    rows = np.arange(8)
    weight = _weights(table, rows, [0, 1, 2])
    assert np.isclose(weight[:4].sum(), 0.25)
    assert np.isclose(weight[4:6].sum(), 0.25)
    assert np.isclose(weight[6:].sum(), 0.5)
    assert np.isclose(weight[:6].sum(), weight[6:].sum())


def test_dedupe_by_real_path(tmp_path: object) -> None:
    from pathlib import Path

    base = Path(str(tmp_path))
    (base / "a.rgl").write_bytes(b"a")
    (base / "b.rgl").write_bytes(b"b")
    runs = [
        Run("1", str(base / "a.rgl"), "0", "f", 0, (), 0),
        Run("2", str(base / "." / "a.rgl"), "0", "f", 0, (), 0),
        Run("3", str(base / "b.rgl"), "1", "g", 1, (1,), 2),
    ]
    assert len(_dedupe(runs)) == 2
