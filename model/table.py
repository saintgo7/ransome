"""rgfeat 로 만든 창 표와 창 이름표. 특징을 파이썬으로 다시 계산하지 않는다."""

from __future__ import annotations

import csv
import hashlib
import io
import json
import os
import subprocess
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Sequence

import numpy as np

from .features import EVERY_MS, LABEL_TAIL_MS, RG_NFEAT


@dataclass(frozen=True)
class Run:
    key: str
    path: str
    run: str
    family: str
    label: int
    destroy_ms: tuple[int, ...]
    dur_ms: int


@dataclass
class Table:
    t_ms: np.ndarray
    x: np.ndarray
    y: np.ndarray
    run_index: np.ndarray
    runs: list[Run]
    rows_by_run: list[np.ndarray]


def _sha256_file(path: str | os.PathLike[str]) -> bytes:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.digest()


def load_runs(dirs: Sequence[str]) -> list[Run]:
    runs: list[Run] = []
    seen: set[str] = set()
    for dir_index, directory in enumerate(dirs):
        base = Path(directory)
        meta = base / "runs.jsonl"
        if not meta.is_file():
            raise FileNotFoundError(f"runs.jsonl 이 없습니다: {meta}")
        with meta.open("r", encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                row = json.loads(line)
                run = str(row["run"])
                family = str(row["family"])
                label = int(row["label"])
                if label not in (0, 1):
                    raise ValueError(f"label 은 0 또는 1 이어야 합니다: {meta}: {run}")
                destroy = tuple(sorted(int(v) for v in row.get("destroy_ms", [])))
                path = base / f"{run}.rgl"
                if not path.is_file():
                    raise FileNotFoundError(f"기록이 없습니다: {path}")
                key = f"{dir_index}:{base.resolve()}:{run}"
                if key in seen:
                    raise ValueError(f"실행이 겹칩니다: {key}")
                seen.add(key)
                runs.append(
                    Run(
                        key=key,
                        path=str(path),
                        run=run,
                        family=family,
                        label=label,
                        destroy_ms=destroy,
                        dur_ms=int(row.get("dur_ms", 0)),
                    )
                )
    return runs


def label_windows(
    t_ms: np.ndarray, destroy_ms: Sequence[int], label: int
) -> np.ndarray:
    """공격은 첫 파괴부터 마지막 파괴 +60초까지 1, 그 뒤는 -1(버림)."""
    y = np.full(t_ms.shape, -1, dtype=np.int8)
    if label == 0:
        y.fill(0)
        return y
    if not destroy_ms:
        y.fill(0)
        return y
    first = int(destroy_ms[0])
    last = int(destroy_ms[-1])
    y[t_ms < first] = 0
    y[(t_ms >= first) & (t_ms <= last + LABEL_TAIL_MS)] = 1
    return y


def parse_rgfeat_csv(text: str) -> tuple[np.ndarray, np.ndarray]:
    reader = csv.reader(io.StringIO(text))
    try:
        header = next(reader)
    except StopIteration:
        return np.empty(0, dtype=np.int64), np.empty((0, RG_NFEAT), dtype=np.int32)
    if len(header) != RG_NFEAT + 1:
        raise ValueError(f"rgfeat 머리 열 수: {len(header)}")
    times: list[int] = []
    values: list[list[int]] = []
    for row in reader:
        if not row:
            continue
        if len(row) != RG_NFEAT + 1:
            raise ValueError(f"rgfeat 행 열 수: {len(row)}")
        times.append(int(row[0]))
        values.append([int(v) for v in row[1:]])
    if not times:
        return np.empty(0, dtype=np.int64), np.empty((0, RG_NFEAT), dtype=np.int32)
    return (
        np.asarray(times, dtype=np.int64),
        np.asarray(values, dtype=np.int32),
    )


def _cache_path(
    cache_dir: Path, run_digest: bytes, rgfeat_digest: bytes, every_ms: int
) -> Path:
    key = hashlib.sha256(
        b"rgt-feat-v1\x00"
        + run_digest
        + rgfeat_digest
        + str(every_ms).encode("ascii")
    ).hexdigest()
    return cache_dir / f"{key}.npz"


def feature_file(
    rgl_path: str,
    rgfeat: str,
    every_ms: int,
    cache_dir: str,
    rgfeat_digest: bytes,
) -> tuple[np.ndarray, np.ndarray]:
    cache = Path(cache_dir)
    cache.mkdir(parents=True, exist_ok=True)
    run_digest = _sha256_file(rgl_path)
    target = _cache_path(cache, run_digest, rgfeat_digest, every_ms)
    if target.is_file():
        try:
            with np.load(target) as data:
                t_ms = np.asarray(data["t_ms"], dtype=np.int64)
                x = np.asarray(data["x"], dtype=np.int32)
            if x.ndim == 2 and x.shape[1] == RG_NFEAT and len(t_ms) == len(x):
                return t_ms, x
        except (OSError, ValueError, KeyError):
            pass
    proc = subprocess.run(
        [rgfeat, rgl_path, "--every-ms", str(every_ms)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=300,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"rgfeat 실패: {rgl_path}: {proc.stderr.strip()}")
    t_ms, x = parse_rgfeat_csv(proc.stdout)
    tmp = cache / f"{target.stem}.{os.getpid()}.tmp.npz"
    np.savez_compressed(tmp, t_ms=t_ms, x=x)
    os.replace(tmp, target)
    return t_ms, x


def _feature_worker(
    args: tuple[str, str, int, str, bytes],
) -> tuple[np.ndarray, np.ndarray]:
    return feature_file(*args)


def build_table(
    runs: Sequence[Run],
    rgfeat: str,
    cache_dir: str,
    jobs: int = 1,
    every_ms: int = EVERY_MS,
) -> Table:
    rgfeat_digest = _sha256_file(rgfeat)
    work = [
        (run.path, rgfeat, every_ms, cache_dir, rgfeat_digest) for run in runs
    ]
    results: list[tuple[np.ndarray, np.ndarray]] = []
    if jobs > 1 and len(work) > 1:
        with ProcessPoolExecutor(max_workers=jobs) as pool:
            for item in pool.map(_feature_worker, work):
                results.append(item)
    else:
        for item in work:
            results.append(feature_file(*item))

    t_parts: list[np.ndarray] = []
    x_parts: list[np.ndarray] = []
    y_parts: list[np.ndarray] = []
    index_parts: list[np.ndarray] = []
    rows_by_run: list[np.ndarray] = []
    offset = 0
    for index, (run, (t_ms, x)) in enumerate(zip(runs, results)):
        y = label_windows(t_ms, run.destroy_ms, run.label)
        n = len(t_ms)
        t_parts.append(t_ms)
        x_parts.append(x)
        y_parts.append(y)
        index_parts.append(np.full(n, index, dtype=np.int32))
        rows_by_run.append(np.arange(offset, offset + n, dtype=np.int64))
        offset += n
    if not t_parts:
        return Table(
            t_ms=np.empty(0, dtype=np.int64),
            x=np.empty((0, RG_NFEAT), dtype=np.int32),
            y=np.empty(0, dtype=np.int8),
            run_index=np.empty(0, dtype=np.int32),
            runs=list(runs),
            rows_by_run=[],
        )
    return Table(
        t_ms=np.concatenate(t_parts),
        x=np.concatenate(x_parts),
        y=np.concatenate(y_parts),
        run_index=np.concatenate(index_parts),
        runs=list(runs),
        rows_by_run=rows_by_run,
    )
