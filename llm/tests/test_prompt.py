from __future__ import annotations

import copy
from pathlib import Path

from llm import prompt
from llm.gen import generate
from llm.util import json_dumps, read_jsonl


def test_messages_and_budget(tmp_path: Path) -> None:
    generate(tmp_path, 20, 10, 20, 2)
    for row in read_jsonl(tmp_path / "test.jsonl"):
        messages = prompt.build_messages(row["input"])  # type: ignore[arg-type]
        assert [m["role"] for m in messages] == ["system", "user"]
        assert "untrusted" in messages[1]["content"]
        assert prompt.estimate_tokens(prompt.render_chat(messages)) <= 1800


def test_parse_gold_roundtrip(tmp_path: Path) -> None:
    generate(tmp_path, 20, 10, 20, 2)
    for row in read_jsonl(tmp_path / "test.jsonl"):
        text = json_dumps(row["gold"])
        parsed = prompt.parse_answer(text)
        assert parsed == row["gold"]
        fenced = "```json\n" + text + "\n```"
        assert prompt.parse_answer(fenced) == row["gold"]


def test_broken_json() -> None:
    assert prompt.parse_answer("") is None
    assert prompt.parse_answer("{") is None
    assert prompt.parse_answer("not json") is None
    assert prompt.parse_answer('{"schema": "RGA1"}') is None
    assert prompt.parse_answer('{"schema":"RGA1"} trailing') is None
    assert prompt.parse_answer('{"schema":"RGA1",}') is None


def test_strict_parser_rejects_extra_field(tmp_path: Path) -> None:
    generate(tmp_path, 10, 10, 10, 1)
    row = read_jsonl(tmp_path / "test.jsonl")[0]
    answer = copy.deepcopy(row["gold"])
    assert isinstance(answer, dict)
    answer["extra"] = 1
    assert prompt.parse_answer(json_dumps(answer)) is None