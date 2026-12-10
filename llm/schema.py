"""RGA1 틀 검사. 점수·근거 검사는 ground.py 가 한다."""
from __future__ import annotations

from typing import Any

from .constants import HYPOTHESES, RGA_FIELDS, VERDICTS


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def rga_schema_errors(rga: object) -> list[str]:
    if not isinstance(rga, dict):
        return ["schema: 답이 객체가 아님"]
    errors: list[str] = []
    keys = set(rga)
    if keys != RGA_FIELDS:
        errors.append(f"schema: 필드가 다름 {sorted(keys ^ RGA_FIELDS, key=str)}")
    if rga.get("schema") != "RGA1":
        errors.append("schema: schema 가 RGA1 이 아님")
    if rga.get("source") not in ("template", "model"):
        errors.append("schema: source 가 template|model 이 아님")
    if rga.get("verdict") not in VERDICTS:
        errors.append("schema: verdict 값이 잘못됨")
    if rga.get("benign_hypothesis") not in HYPOTHESES:
        errors.append("schema: benign_hypothesis 값이 잘못됨")

    evidence = rga.get("evidence")
    if not isinstance(evidence, list) or not 1 <= len(evidence) <= 5:
        errors.append("schema: evidence 는 1..5개 목록이어야 함")
    else:
        for item in evidence:
            if not isinstance(item, dict) or set(item) != {"field", "text"}:
                errors.append("schema: evidence 항목은 field,text 여야 함")
                continue
            if not isinstance(item.get("field"), str) or not isinstance(item.get("text"), str):
                errors.append("schema: evidence field,text 는 글자여야 함")

    summary = rga.get("summary_ko")
    if not isinstance(summary, str) or len(summary) > 400:
        errors.append("schema: summary_ko 는 400자까지")

    steps = rga.get("next_steps")
    if (
        not isinstance(steps, list)
        or not 1 <= len(steps) <= 8
        or any(not _is_int(x) or not 1 <= x <= 8 for x in steps)
    ):
        errors.append("schema: next_steps 는 1..8 가운데 1..8개")

    confidence = rga.get("confidence")
    if isinstance(confidence, bool) or not isinstance(confidence, int) or not 0 <= confidence <= 100:
        errors.append("schema: confidence 는 0..100")
    return errors


def is_valid_rga(rga: Any) -> bool:
    return not rga_schema_errors(rga)