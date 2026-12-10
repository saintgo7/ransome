from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from llm import ground
from llm.constants import RGI_FIELDS
from llm.gen import generate
from llm.schema import rga_schema_errors
from llm.util import json_dumps, read_jsonl


@pytest.fixture(scope="module")
def dataset(tmp_path_factory: pytest.TempPathFactory) -> Path:
    out = tmp_path_factory.mktemp("rgdata")
    generate(out, 120, 40, 60, 11)
    return out


def test_schema_and_ground(dataset: Path) -> None:
    for part in ("train", "val", "test"):
        rows = read_jsonl(dataset / f"{part}.jsonl")
        assert rows
        for row in rows:
            rgi = row["input"]
            answer = row["gold"]
            assert isinstance(rgi, dict) and isinstance(answer, dict)
            assert set(rgi) == RGI_FIELDS
            assert len(rgi["fam"]) == 9  # type: ignore[arg-type]
            assert len(rgi["feat"]) == 40  # type: ignore[arg-type]
            assert not rga_schema_errors(answer)
            assert not ground.check(rgi, answer)
            assert sum(rgi["fam"]) == rgi["total"]  # type: ignore[arg-type]
            assert 1 <= int(rgi["level"]) <= 3  # type: ignore[arg-type]


def test_determinism(tmp_path: Path) -> None:
    a = tmp_path / "a"
    b = tmp_path / "b"
    generate(a, 40, 20, 30, 7)
    generate(b, 40, 20, 30, 7)
    for name in ("train.jsonl", "val.jsonl", "test.jsonl", "manifest.json"):
        assert (a / name).read_bytes() == (b / name).read_bytes()
    generate(b, 40, 20, 30, 8)
    assert (a / "train.jsonl").read_bytes() != (b / "train.jsonl").read_bytes()


def test_no_leakage_or_overlap(dataset: Path) -> None:
    seen: dict[str, str] = {}
    forbidden = re.compile(r"ransim|benign|simul|모의", re.I)
    for part in ("train", "val", "test"):
        for row in read_jsonl(dataset / f"{part}.jsonl"):
            rgi = row["input"]
            assert isinstance(rgi, dict)
            text = json_dumps(rgi)
            assert str(row["scenario"]) not in text
            assert not forbidden.search(text)
            key = json_dumps({k: rgi[k] for k in ("fam", "feat", "paths", "suspects", "cmds")})
            assert key not in seen
            seen[key] = part


def test_test_only_scenarios_and_hard_fraction(dataset: Path) -> None:
    manifest = json.loads((dataset / "manifest.json").read_text(encoding="utf-8"))
    train_scenarios = set(manifest["parts"]["train"]["scenarios"])
    test_scenarios = set(manifest["parts"]["test"]["scenarios"])
    hidden = test_scenarios - train_scenarios
    assert sum(1 for name in hidden if name.startswith("rw_")) >= 3
    assert sum(1 for name in hidden if name.startswith("bn_")) >= 3
    for part in ("train", "val", "test"):
        assert manifest["parts"][part]["hard_fraction"] >= 0.25


def test_grey_pairs_share_feature_vector(dataset: Path) -> None:
    rows = read_jsonl(dataset / "test.jsonl")
    by_feat: dict[str, set[str]] = {}
    for row in rows:
        rgi = row["input"]
        answer = row["gold"]
        assert isinstance(rgi, dict) and isinstance(answer, dict)
        by_feat.setdefault(json_dumps(rgi["feat"]), set()).add(str(answer["verdict"]))
    shared = sum(
        1
        for row in rows
        if isinstance(row["input"], dict)
        and by_feat[json_dumps(row["input"]["feat"])] == {"ransom_likely", "benign_likely"}
    )
    assert shared >= 0.25 * len(rows)


def test_custom_test_scenarios(tmp_path: Path) -> None:
    spec = tmp_path / "hidden.json"
    spec.write_text(
        json_dumps([{"name": "custom_rw_case", "base": "rw_full_overwrite", "kind": "ransomware"}]),
        encoding="utf-8",
    )
    out = tmp_path / "out"
    generate(out, 60, 30, 60, 3, spec)
    train_names = {str(r["scenario"]) for r in read_jsonl(out / "train.jsonl")}
    test_names = {str(r["scenario"]) for r in read_jsonl(out / "test.jsonl")}
    assert "custom_rw_case" in test_names
    assert "custom_rw_case" not in train_names