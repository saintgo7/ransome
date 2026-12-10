"""내보낸 RGT1 을 파이썬 정수 평가와 C 평가로 대조한다."""

from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Any, Sequence

import numpy as np

from .cbuild import parity_binary
from .features import FEATURE_CAPS, RG_NFEAT
from .rgt import eval_q16, parse
from .table import Table


def random_vectors(rng: np.random.Generator, count: int) -> np.ndarray:
    caps = np.asarray(FEATURE_CAPS, dtype=np.int64)
    half = count // 2
    small_caps = np.minimum(caps, 128)
    first = rng.integers(0, small_caps + 1, size=(half, RG_NFEAT), dtype=np.int64)
    second = rng.integers(0, caps + 1, size=(count - half, RG_NFEAT), dtype=np.int64)
    return np.concatenate([first, second]).astype(np.int32)


def real_vectors(
    table: Table,
    run_indices: Sequence[int],
    rng: np.random.Generator,
    count: int,
) -> np.ndarray:
    blocks = [table.rows_by_run[index] for index in run_indices]
    blocks = [block for block in blocks if len(block)]
    if not blocks or count <= 0:
        return np.empty((0, RG_NFEAT), dtype=np.int32)
    rows = np.concatenate(blocks)
    take = min(count, len(rows))
    chosen = rng.choice(rows, size=take, replace=False)
    return np.asarray(table.x[chosen], dtype=np.int32)


def python_eval(blob: bytes, vectors: np.ndarray) -> np.ndarray:
    model = parse(blob)
    out = np.empty(len(vectors), dtype=np.int64)
    for i, row in enumerate(vectors):
        out[i] = eval_q16(model, [int(v) for v in row])
    return out


def c_eval(binary: str, model_path: str, vectors: np.ndarray) -> np.ndarray:
    if len(vectors) == 0:
        return np.empty(0, dtype=np.int64)
    text = "\n".join(" ".join(str(int(v)) for v in row) for row in vectors) + "\n"
    proc = subprocess.run(
        [binary, model_path],
        input=text,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=300,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"C 패리티 실패: {proc.stderr.strip()}")
    lines = [line for line in proc.stdout.splitlines() if line.strip()]
    if len(lines) != len(vectors):
        raise RuntimeError(f"C 패리티 줄 수: {len(lines)} != {len(vectors)}")
    return np.asarray([int(line) for line in lines], dtype=np.int64)


def check_parity(
    model_path: str,
    vectors: np.ndarray,
    build_dir: str,
) -> dict[str, Any]:
    blob = Path(model_path).read_bytes()
    binary = parity_binary(build_dir)
    expected = python_eval(blob, vectors)
    actual = c_eval(binary, model_path, vectors)
    mismatch = int(np.count_nonzero(expected != actual))
    return {
        "vectors": int(len(vectors)),
        "mismatch": mismatch,
        "max_abs_diff": int(np.max(np.abs(expected - actual))) if len(vectors) else 0,
    }
