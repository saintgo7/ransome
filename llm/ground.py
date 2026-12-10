"""RGA1 이 RGI1 에 근거하는지 검사한다."""
from __future__ import annotations

import re
from typing import Sequence

from .constants import FEATURE_INDEX
from .schema import rga_schema_errors
from .score import strong_count
from .util import basename

_NUM_RE = re.compile(r"(?<![\w.])-?\d+(?:\.\d+)?")
_PATH_RE = re.compile(r"[A-Za-z]:\\[^\s\"'<>|]*")
_FILE_RE = re.compile(r"[^\s\\/:*?\"<>|]+\.[A-Za-z0-9]{1,8}")


def _numbers_in_text(text: str) -> set[float]:
    result: set[float] = set()
    for match in _NUM_RE.finditer(text):
        try:
            result.add(float(match.group(0)))
        except ValueError:
            continue
    return result


def _collect_numbers(value: object, out: set[float]) -> None:
    if isinstance(value, bool):
        return
    if isinstance(value, (int, float)):
        out.add(float(value))
    elif isinstance(value, str):
        out.update(_numbers_in_text(value))
    elif isinstance(value, dict):
        for key, item in value.items():
            _collect_numbers(key, out)
            _collect_numbers(item, out)
    elif isinstance(value, (list, tuple)):
        for item in value:
            _collect_numbers(item, out)


def _input_text(rgi: dict[str, object]) -> str:
    parts: list[str] = []

    def walk(value: object) -> None:
        if isinstance(value, str):
            parts.append(value)
        elif isinstance(value, dict):
            for item in value.values():
                walk(item)
        elif isinstance(value, (list, tuple)):
            for item in value:
                walk(item)

    walk(rgi)
    return "\n".join(parts)


def _name_candidates(text: str) -> set[str]:
    found: set[str] = set()
    for regex in (_PATH_RE, _FILE_RE):
        for match in regex.finditer(text):
            candidate = match.group(0).rstrip(".,;:!?")
            if candidate:
                found.add(candidate)
    return found


def _resolve_field(rgi: dict[str, object], field: str) -> tuple[str, object] | None:
    if field.startswith("feat."):
        name = field[5:]
        if name not in FEATURE_INDEX:
            return None
        feat = rgi.get("feat")
        if not isinstance(feat, list) or len(feat) != 40:
            return None
        return "number", feat[FEATURE_INDEX[name]]
    if field.startswith("fam.F") and field[5:].isdigit():
        n = int(field[5:])
        fam = rgi.get("fam")
        if not isinstance(fam, list) or len(fam) != 9 or not 1 <= n <= 9:
            return None
        return "number", fam[n - 1]
    if field.startswith("paths[") and field.endswith("]"):
        try:
            idx = int(field[6:-1])
        except ValueError:
            return None
        paths = rgi.get("paths")
        if not isinstance(paths, list) or not 0 <= idx < len(paths):
            return None
        return "path", paths[idx]
    if field.startswith("suspects["):
        rest = field[9:]
        idx_text, sep, key = rest.partition("]")
        if not sep or not key.startswith("."):
            return None
        try:
            idx = int(idx_text)
        except ValueError:
            return None
        suspects = rgi.get("suspects")
        if not isinstance(suspects, list) or not 0 <= idx < len(suspects):
            return None
        item = suspects[idx]
        if not isinstance(item, dict):
            return None
        name = key[1:]
        if name not in ("image", "pid", "age_s", "wr_kbps", "loc") or name not in item:
            return None
        return ("image" if name == "image" else "number"), item[name]
    if field.startswith("cmds[") and field.endswith("]"):
        try:
            idx = int(field[5:-1])
        except ValueError:
            return None
        cmds = rgi.get("cmds")
        if not isinstance(cmds, list) or not 0 <= idx < len(cmds):
            return None
        return "cmd", cmds[idx]
    if field.startswith("timeline["):
        rest = field[9:]
        idx_text, sep, key = rest.partition("]")
        if not sep or key not in (".dt_ms", ".level"):
            return None
        try:
            idx = int(idx_text)
        except ValueError:
            return None
        timeline = rgi.get("timeline")
        if not isinstance(timeline, list) or not 0 <= idx < len(timeline):
            return None
        item = timeline[idx]
        if not isinstance(item, dict) or key[1:] not in item:
            return None
        return "number", item[key[1:]]
    if field in ("level", "total", "caps", "test_flag"):
        if field not in rgi:
            return None
        return "number", rgi[field]
    if field in ("host", "os_code", "wall", "incident_id", "agent_id", "schema"):
        if field not in rgi:
            return None
        return "text", rgi[field]
    return None


def _field_consistent(kind: str, expected: object, text: str) -> bool:
    if kind == "number":
        if isinstance(expected, bool) or not isinstance(expected, (int, float)):
            return False
        return float(expected) in _numbers_in_text(text)
    if kind == "path":
        value = str(expected)
        return value in text or basename(value) in text
    if kind == "cmd":
        return str(expected) in text
    if kind == "image":
        value = str(expected)
        return value in text or basename(value) in text
    return str(expected) in text


def check(rgi: dict[str, object], rga: object) -> list[str]:
    """위반 목록. 비어 있으면 근거가 맞는다."""
    violations: list[str] = list(rga_schema_errors(rga))
    if violations or not isinstance(rga, dict):
        return violations
    input_numbers: set[float] = set()
    _collect_numbers(rgi, input_numbers)
    blob = _input_text(rgi).lower()

    verdict = rga.get("verdict")
    fam = rgi.get("fam")
    level = rgi.get("level")
    if isinstance(fam, list) and len(fam) == 9 and all(isinstance(x, int) for x in fam):
        strong = strong_count(fam)
        if (level == 3 or strong >= 2) and verdict == "benign_likely":
            violations.append("rule: 강한 증거인데 benign_likely")

    evidence = rga.get("evidence")
    if isinstance(evidence, list):
        for item in evidence:
            if not isinstance(item, dict):
                continue
            field = item.get("field")
            text = item.get("text")
            if not isinstance(field, str) or not isinstance(text, str):
                continue
            resolved = _resolve_field(rgi, field)
            if resolved is None:
                violations.append(f"field: 입력에 없는 근거 {field}")
                continue
            kind, expected = resolved
            if not _field_consistent(kind, expected, text):
                violations.append(f"field: {field} 의 값과 다른 근거 {text[:60]}")
            for number in _numbers_in_text(text):
                if number not in input_numbers:
                    violations.append(f"number: 입력에 없는 수 {number:g}")
            for name in _name_candidates(text):
                if name.lower() not in blob:
                    violations.append(f"name: 입력에 없는 이름 {name}")

    summary = rga.get("summary_ko")
    if isinstance(summary, str):
        for number in _numbers_in_text(summary):
            if number not in input_numbers:
                violations.append(f"number: 입력에 없는 수 {number:g}")
        for name in _name_candidates(summary):
            if name.lower() not in blob:
                violations.append(f"name: 입력에 없는 이름 {name}")
    return violations


def violations(rgi: dict[str, object], rga: object) -> list[str]:
    return check(rgi, rga)


def check_grounding(rgi: dict[str, object], rga: object) -> list[str]:
    return check(rgi, rga)


def count_invented(items: Sequence[str]) -> int:
    return sum(1 for item in items if item.startswith(("number:", "name:")))


def invented(rgi: dict[str, object], rga: object) -> int:
    return count_invented(check(rgi, rga))


ground = check
validate = check