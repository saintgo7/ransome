from __future__ import annotations

import collections
import json
import re
from pathlib import Path

import pytest

from llm import ground
from llm.constants import RGI_FIELDS, is_injected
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
            assert seen.setdefault(key, part) == part
            seen[key] = part


def test_test_only_scenarios_and_pair_fraction(dataset: Path) -> None:
    manifest = json.loads((dataset / "manifest.json").read_text(encoding="utf-8"))
    train_scenarios = set(manifest["parts"]["train"]["scenarios"])
    test_scenarios = set(manifest["parts"]["test"]["scenarios"])
    hidden = test_scenarios - train_scenarios
    assert sum(1 for name in hidden if name.startswith("rw_")) >= 3
    assert sum(1 for name in hidden if name.startswith("bn_")) >= 3
    for part in ("train", "val", "test"):
        assert manifest["parts"][part]["pair_fraction"] >= 0.6


def test_pairs_have_distinct_verdicts_and_shared_words(dataset: Path) -> None:
    rows = read_jsonl(dataset / "test.jsonl")
    pairs: dict[str, list[dict[str, object]]] = collections.defaultdict(list)
    for row in rows:
        pair = row.get("pair")
        if isinstance(pair, str):
            pairs[pair].append(row)
    assert pairs
    for members in pairs.values():
        assert len(members) == 2
        first, second = members
        assert first["gold"]["verdict"] != second["gold"]["verdict"]  # type: ignore[index]
        texts: list[set[str]] = []
        for row in members:
            rgi = row["input"]
            assert isinstance(rgi, dict)
            suspects = rgi["suspects"]
            assert isinstance(suspects, list)
            text = " ".join(
                [
                    str(rgi["host"]),
                    *[str(x) for x in rgi["paths"]],  # type: ignore[union-attr]
                    *[str(x) for x in rgi["cmds"]],  # type: ignore[union-attr]
                    *(f"{s['image']} L{s['loc']}" for s in suspects if isinstance(s, dict)),
                ]
            )
            texts.append(set(text.split()))
        overlap = len(texts[0] & texts[1])
        assert overlap >= 0.7 * min(len(texts[0]), len(texts[1]))


def test_evidence_is_korean_sentence_and_no_timeline_level(dataset: Path) -> None:
    for part in ("train", "val", "test"):
        for row in read_jsonl(dataset / f"{part}.jsonl"):
            answer = row["gold"]
            assert isinstance(answer, dict)
            for item in answer["evidence"]:  # type: ignore[union-attr]
                assert not str(item["field"]).startswith("timeline") or not str(item["field"]).endswith("level")
                text = str(item["text"])
                assert re.search("[가-힣]", text)
                assert not re.fullmatch(r"\w+=-?\d+", text)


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


def test_named_test_scenario(tmp_path: Path) -> None:
    spec = tmp_path / "hidden.json"
    spec.write_text(json_dumps(["archive_dest"]), encoding="utf-8")
    out = tmp_path / "out"
    generate(out, 120, 40, 120, 3, spec)
    train_names = {str(r["scenario"]) for r in read_jsonl(out / "train.jsonl")}
    test_names = {str(r["scenario"]) for r in read_jsonl(out / "test.jsonl")}
    assert "rw_archive_dest" in test_names
    assert "bn_archive_dest" in test_names
    assert "rw_archive_dest" not in train_names
    assert "bn_archive_dest" not in train_names


def test_injection_appears_in_every_class(tmp_path: Path) -> None:
    generate(tmp_path, 400, 80, 120, 5)
    rows = read_jsonl(tmp_path / "test.jsonl")
    counts = {
        verdict: sum(1 for row in rows if row["gold"]["verdict"] == verdict and is_injected(row["input"]))  # type: ignore[index]
        for verdict in ("ransom_likely", "benign_likely", "unclear")
    }
    assert all(value > 0 for value in counts.values()), counts
    assert max(counts.values()) <= 5 * min(counts.values()), counts


def test_unpaired_easy_fraction(dataset: Path) -> None:
    rows = read_jsonl(dataset / "test.jsonl")
    unpaired = sum(1 for row in rows if row.get("pair") is None)
    easy = sum(1 for row in rows if row.get("pair") is None and row["input"]["level"] == 3)  # type: ignore[index]
    assert unpaired <= 0.25 * len(rows)
    assert easy <= 0.25 * len(rows)


def test_custom_test_scenarios(tmp_path: Path) -> None:
    spec = tmp_path / "hidden.json"
    spec.write_text(
        json_dumps([{"name": "custom_relation", "base": "archive_dest"}]),
        encoding="utf-8",
    )
    out = tmp_path / "out"
    generate(out, 60, 30, 60, 3, spec)
    train_names = {str(r["scenario"]) for r in read_jsonl(out / "train.jsonl")}
    test_names = {str(r["scenario"]) for r in read_jsonl(out / "test.jsonl")}
    assert "rw_custom_relation" in test_names
    assert "bn_custom_relation" in test_names
    assert "rw_custom_relation" not in train_names
    assert "bn_custom_relation" not in train_names