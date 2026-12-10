from __future__ import annotations

import shutil
from pathlib import Path

import numpy as np
import pytest

from model.features import FEATURE_CAPS, RG_NFEAT
from model.parity import check_parity, random_vectors, real_vectors
from model.rgt import LEAF, Node, pack_model
from model.table import Run, Table


def test_random_vectors_shape_and_range() -> None:
    rng = np.random.default_rng(0)
    vectors = random_vectors(rng, 100)
    assert vectors.shape == (100, RG_NFEAT)
    assert vectors.dtype == np.int32
    for j, cap in enumerate(FEATURE_CAPS):
        assert int(vectors[:, j].min()) >= 0
        assert int(vectors[:, j].max()) <= cap


def test_real_vectors_samples_only_given_runs() -> None:
    runs = [
        Run("a", "a", "0", "a", 0, (), 0),
        Run("b", "b", "1", "b", 1, (1,), 2),
    ]
    table = Table(
        t_ms=np.array([0, 1, 2, 3], dtype=np.int64),
        x=np.arange(160, dtype=np.int32).reshape(4, 40),
        y=np.array([0, 0, 1, -1], dtype=np.int8),
        run_index=np.array([0, 0, 1, 1], dtype=np.int32),
        runs=runs,
        rows_by_run=[np.array([0, 1]), np.array([2, 3])],
    )
    rng = np.random.default_rng(1)
    picked = real_vectors(table, [1], rng, 10)
    assert picked.shape == (2, 40)
    assert set(picked[:, 0].tolist()) <= {80, 120}


@pytest.mark.skipif(shutil.which("cc") is None, reason="C 컴파일러가 없습니다")
def test_c_and_python_parity(tmp_path: Path) -> None:
    nodes = [
        Node(9, 1, 2, 3),
        Node(LEAF, 0, 0, -100),
        Node(6, 3, 4, 2),
        Node(LEAF, 0, 0, 50),
        Node(LEAF, 0, 0, 70),
    ]
    model_path = tmp_path / "model.rgt"
    model_path.write_bytes(pack_model([0], nodes, 10))
    rng = np.random.default_rng(2)
    vectors = random_vectors(rng, 200)
    result = check_parity(str(model_path), vectors, str(tmp_path / "bin"))
    assert result["vectors"] == 200
    assert result["mismatch"] == 0
    assert result["max_abs_diff"] == 0
