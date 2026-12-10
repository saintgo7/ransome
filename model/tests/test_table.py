from __future__ import annotations

import os
import stat
from pathlib import Path

import numpy as np

from model.table import (
    Run,
    feature_file,
    label_windows,
    load_runs,
    parse_rgfeat_csv,
)


def test_label_windows_attack_boundaries() -> None:
    t = np.array([0, 999, 1000, 2000, 62000, 62001], dtype=np.int64)
    y = label_windows(t, [1000, 2000], 1)
    assert y.tolist() == [0, 0, 1, 1, 1, -1]


def test_label_windows_ordinary_and_empty_attack() -> None:
    t = np.array([0, 500, 90000], dtype=np.int64)
    assert label_windows(t, [], 0).tolist() == [0, 0, 0]
    assert label_windows(t, [], 1).tolist() == [0, 0, 0]


def test_parse_rgfeat_csv() -> None:
    header = ",".join(["t_ms"] + [f"f{i}" for i in range(40)])
    text = header + "\n0," + ",".join(["0"] * 40) + "\n250," + ",".join(["1"] * 40) + "\n"
    t, x = parse_rgfeat_csv(text)
    assert t.tolist() == [0, 250]
    assert x.shape == (2, 40)
    assert int(x[1, 39]) == 1
    empty_t, empty_x = parse_rgfeat_csv(header + "\n")
    assert len(empty_t) == 0 and empty_x.shape == (0, 40)


def test_load_runs(tmp_path: Path) -> None:
    (tmp_path / "0.rgl").write_bytes(b"RGL1")
    (tmp_path / "runs.jsonl").write_text(
        '{"run":"0","family":"f","label":1,"destroy_ms":[9,3],"dur_ms":10}\n',
        encoding="utf-8",
    )
    runs = load_runs([str(tmp_path)])
    assert len(runs) == 1
    assert runs[0].destroy_ms == (3, 9)
    assert runs[0].family == "f"


def test_feature_cache_uses_content_hash(tmp_path: Path) -> None:
    count = tmp_path / "count"
    script = tmp_path / "rgfeat"
    header = ",".join(["t_ms"] + [f"f{i}" for i in range(40)])
    row = "0," + ",".join(["0"] * 40)
    script.write_text(
        "#!/bin/sh\n"
        f'echo x >> "{count}"\n'
        f'printf "%s\\n%s\\n" "{header}" "{row}"\n',
        encoding="utf-8",
    )
    script.chmod(script.stat().st_mode | stat.S_IEXEC)
    a = tmp_path / "a.rgl"
    b = tmp_path / "b.rgl"
    a.write_bytes(b"same")
    b.write_bytes(b"same")
    cache = tmp_path / "cache"
    digest = b"rgfeat-test"
    t1, x1 = feature_file(str(a), str(script), 250, str(cache), digest)
    t2, x2 = feature_file(str(b), str(script), 250, str(cache), digest)
    assert t1.tolist() == t2.tolist() == [0]
    assert x1.shape == x2.shape == (1, 40)
    assert len(count.read_text(encoding="utf-8").splitlines()) == 1
    assert len(list(cache.glob("*.npz"))) == 1


def test_run_dataclass() -> None:
    run = Run("k", "p", "0", "fam", 0, (), 0)
    assert run.label == 0
    assert os.path.basename(run.path) == "p"
