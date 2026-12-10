from __future__ import annotations

import copy
import json
from pathlib import Path

from llm import ground
from llm.gen import generate
from llm.util import read_jsonl


def _rows(tmp_path: Path) -> list[dict[str, object]]:
    generate(tmp_path, 60, 30, 60, 4)
    return read_jsonl(tmp_path / "test.jsonl")


def test_altered_number(tmp_path: Path) -> None:
    rows = _rows(tmp_path)
    row = next(r for r in rows if isinstance(r["gold"], dict) and r["gold"]["evidence"])
    answer = copy.deepcopy(row["gold"])
    assert isinstance(answer, dict)
    evidence = answer["evidence"]
    assert isinstance(evidence, list)
    evidence[0]["text"] = str(evidence[0]["text"]) + " 987654"
    violations = ground.check(row["input"], answer)  # type: ignore[arg-type]
    assert any(v.startswith("number:") for v in violations)


def test_invented_program_name(tmp_path: Path) -> None:
    rows = _rows(tmp_path)
    row = rows[0]
    answer = copy.deepcopy(row["gold"])
    assert isinstance(answer, dict)
    answer["summary_ko"] = "악성프로그램 malware_unknown.exe 를 확인했습니다."
    violations = ground.check(row["input"], answer)  # type: ignore[arg-type]
    assert any(v.startswith("name:") for v in violations)


def test_field_value_must_match(tmp_path: Path) -> None:
    rows = _rows(tmp_path)
    row = next(r for r in rows if any(e["field"].startswith("feat.") for e in r["gold"]["evidence"]))  # type: ignore[index]
    answer = copy.deepcopy(row["gold"])
    assert isinstance(answer, dict)
    for item in answer["evidence"]:  # type: ignore[union-attr]
        if str(item["field"]).startswith("feat."):
            item["text"] = "mm_60=999999"
            break
    violations = ground.check(row["input"], answer)  # type: ignore[arg-type]
    assert any(v.startswith("field:") for v in violations)


def test_strong_evidence_cannot_be_benign(tmp_path: Path) -> None:
    rows = _rows(tmp_path)
    row = next(
        r
        for r in rows
        if r["input"]["level"] == 3  # type: ignore[index]
        or sum(1 for x in r["input"]["fam"][:5] if x >= 25) >= 2  # type: ignore[index]
    )
    answer = copy.deepcopy(row["gold"])
    assert isinstance(answer, dict)
    answer["verdict"] = "benign_likely"
    violations = ground.check(row["input"], answer)  # type: ignore[arg-type]
    assert any(v.startswith("rule:") for v in violations)


def test_changed_name_in_sentence(tmp_path: Path) -> None:
    rows = _rows(tmp_path)
    row = next(
        r
        for r in rows
        if any(e["field"] == "suspects[0].image" for e in r["gold"]["evidence"])  # type: ignore[index]
    )
    answer = copy.deepcopy(row["gold"])
    assert isinstance(answer, dict)
    for item in answer["evidence"]:  # type: ignore[union-attr]
        if item["field"] == "suspects[0].image":
            item["text"] = '"unknown_evil.exe" 프로그램이 "C:\\Temp" 경로에서 실행됐습니다.'
            break
    violations = ground.check(row["input"], answer)  # type: ignore[arg-type]
    assert any(v.startswith("name:") for v in violations)


def test_changed_number_in_sentence(tmp_path: Path) -> None:
    rows = _rows(tmp_path)
    row = next(
        r
        for r in rows
        if any(e["field"].startswith("feat.") for e in r["gold"]["evidence"])  # type: ignore[index]
    )
    answer = copy.deepcopy(row["gold"])
    assert isinstance(answer, dict)
    for item in answer["evidence"]:  # type: ignore[union-attr]
        if str(item["field"]).startswith("feat."):
            item["text"] = "일 분 사이에 문서 987654개가 수정됐습니다."
            break
    violations = ground.check(row["input"], answer)  # type: ignore[arg-type]
    assert any(v.startswith("number:") for v in violations)


def test_schema_rejects_extra_field(tmp_path: Path) -> None:
    rows = _rows(tmp_path)
    answer = copy.deepcopy(rows[0]["gold"])
    assert isinstance(answer, dict)
    answer["extra"] = 1
    assert ground.check(rows[0]["input"], answer)  # type: ignore[arg-type]
    assert json.loads(json.dumps(answer))["extra"] == 1