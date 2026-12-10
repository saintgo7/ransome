"""생성기의 참값으로 RGA1 정답을 만든다."""
from __future__ import annotations

import random

from .constants import FEATURE_NAMES
from .util import basename, josa

HYP_KO = {
    "none": "작업",
    "archive": "압축",
    "backup": "백업",
    "transcode": "변환",
    "cleanup": "정리",
    "install": "설치",
    "drm": "문서 보안",
    "sync": "동기화",
    "other": "작업",
}

RANSOM_SUMMARY: tuple[str, ...] = (
    "{prog}{i} 사용자 문서를 바꾼 것으로 보입니다. 랜섬웨어 가능성이 큽니다.",
    "{prog}의 행위가 정상 작업으로 보기 어렵습니다. 즉시 격리가 필요합니다.",
    "문서 변경이 랜섬웨어의 전형적인 모습과 닮았습니다.",
    "{prog}{eun} 사용자 파일을 알아볼 수 없게 만들고 있습니다.",
    "{prog}{i} 폴더를 옮겨 다니며 문서를 바꿨습니다.",
    "{prog}의 쓰기 범위가 평소와 다릅니다.",
    "여러 파일에서 의심스러운 변경이 확인됐습니다.",
    "{prog}{i} 만든 변경은 정상 작업으로 설명되지 않습니다.",
    "{prog}의 위치와 실행 시각이 수상합니다. 파일 파괴가 진행 중입니다.",
    "{prog}{eun} 정상 프로그램 이름을 빌려 쓰지만 행위는 수상합니다.",
    "파일 내용이 사용자 동의 없이 바뀌었습니다.",
    "{prog}{i} 문서를 골라 바꾼 흔적이 있습니다.",
    "랜섬웨어의 파일 파괴 행위로 보입니다.",
    "{prog}의 변경은 사용자가 요청한 작업과 다릅니다.",
    "문서가 손상되는 동안 뚜렷한 정상 작업 이유는 없습니다.",
    "{prog}{i} 만든 변경은 되돌리기 어렵습니다.",
    "파일 변경 범위가 랜섬웨어를 의심하게 합니다.",
    "{prog}의 행위는 암호화나 파괴와 일치합니다.",
    "사용자 문서가 의심 프로그램에 의해 변경됐습니다.",
    "{prog}{eun} 랜섬웨어로 판단할 만한 행위를 보였습니다.",
    "문서 변경이 반복되고 있습니다. 랜섬웨어 가능성이 큽니다.",
    "{prog}의 파일 변경은 정상적인 백업으로 보기 어렵습니다.",
    "의심 프로그램이 문서를 대상으로 삼았습니다.",
    "{prog}{i} 수행한 작업은 랜섬웨어의 전형적인 징후입니다.",
)

BENIGN_SUMMARY: tuple[str, ...] = (
    "{prog}{i} {hyp} 작업을 한 것으로 보입니다. 정상 작업으로 판단합니다.",
    "{prog}의 변경은 {hyp} 과정에서 생긴 흔적입니다.",
    "사용자 파일이 의도한 대로 처리됐습니다. 랜섬웨어 징후는 없습니다.",
    "{prog}의 변경 범위가 작업과 맞습니다.",
    "{prog}{i} 만든 파일은 작업의 산출물로 보입니다.",
    "{prog}의 쓰기 행위가 사용자의 작업과 맞습니다.",
    "{prog}{i} 처리한 파일은 정상적인 산출물입니다.",
    "랜섬웨어에서 보이는 협박문이나 미끼 흔적이 없습니다.",
    "{prog}의 행위는 정상적인 {hyp} 작업으로 설명됩니다.",
    "파일 변경이 사용자 작업 목적과 일치합니다.",
    "{prog}{i} 처리한 결과는 의도된 것입니다.",
    "{hyp} 작업의 전형적인 흔적입니다. 랜섬웨어가 아닙니다.",
    "문서 손상이나 복구 방해 명령이 확인되지 않습니다.",
    "{prog}의 변경은 정상 작업의 일부입니다.",
    "파일이 의도한 대로 처리됐습니다. 랜섬웨어 징후는 없습니다.",
    "{prog}{eun} 사용자 작업을 돕는 프로그램으로 보입니다.",
    "변경된 파일은 정상적으로 열람할 수 있습니다.",
    "{prog}의 행위는 {hyp} 작업으로 이해됩니다.",
    "랜섬웨어로 볼 만한 결정적인 단서가 없습니다.",
    "{prog}{i} 만든 변경은 사용자에게 해롭지 않습니다.",
    "정상적인 {hyp} 작업에서 나타나는 패턴입니다.",
    "{prog}의 파일 변경은 작업 목적과 일치합니다.",
    "협박문이나 미끼 파일 훼손이 없습니다. 정상으로 봅니다.",
    "{prog}{eun} 정상적인 업무 도구로 보입니다.",
)

UNCLEAR_SUMMARY: tuple[str, ...] = (
    "{prog}의 행위만으로 랜섬웨어인지 판단하기 어렵습니다.",
    "일부 파일이 바뀌었지만 정상 작업일 가능성도 남습니다.",
    "{prog}{i} 한 일은 분명하지 않습니다. 사용자 확인이 필요합니다.",
    "변경 흔적이 적어 랜섬웨어라고 단정할 수 없습니다.",
    "{prog}의 이름과 행위가 서로 다른 이야기를 합니다.",
    "정상 도구가 쓰인 것 같지만 변경 범위가 평소와 다릅니다.",
    "{prog}의 정체와 목적이 분명하지 않습니다.",
    "파일 손상이 일부 보이지만 원인을 특정하기 어렵습니다.",
    "{prog}의 행위는 정상 작업과 랜섬웨어 사이에 있습니다.",
    "단서가 서로 충돌합니다. 랜섬웨어인지 정상 작업인지 불분명합니다.",
    "{prog}{i} 바꾼 파일만으로 판단을 미루는 편이 좋습니다.",
    "{prog}에 대한 정보가 부족합니다. 사용자에게 물어봐야 합니다.",
    "일부 특징은 랜섬웨어를 닮았지만 결정적인 증거는 없습니다.",
    "{prog}의 행위가 정상 작업에도 나타날 수 있습니다.",
    "파일 변경은 있었으나 협박문이나 미끼 흔적은 없습니다.",
    "{prog}의 실행 시각과 위치가 수상하지만 단정할 수 없습니다.",
    "정상 작업과 랜섬웨어의 경계에 있는 사건입니다.",
    "{prog}{i} 한 변경이 의도된 것인지 확인해야 합니다.",
    "자료가 충분하지 않습니다. 추가 사건을 기다려야 합니다.",
    "{prog}의 행위가 일시적일 수 있습니다. 지금은 판단 보류입니다.",
    "일부 파일만 바뀌었고 나머지는 그대로입니다. 원인이 불분명합니다.",
    "{prog}{eun} 사용자 작업과 겹쳐 보여 섣불리 판단하기 어렵습니다.",
    "랜섬웨어 가능성을 배제할 수 없지만 정상 작업 가능성도 있습니다.",
    "{prog}의 행위를 한쪽으로 해석하기 어렵습니다.",
)


def _field_value(rgi: dict[str, object], field: str) -> str:
    if field.startswith("feat."):
        name = field[5:]
        if name in FEATURE_NAMES:
            feat = rgi["feat"]
            assert isinstance(feat, list)
            return f"{name}={feat[FEATURE_NAMES.index(name)]}"
    elif field.startswith("fam.F") and field[5:].isdigit():
        n = int(field[5:])
        fam = rgi["fam"]
        assert isinstance(fam, list)
        if 1 <= n <= 9:
            return f"F{n}={fam[n - 1]}"
    elif field.startswith("paths[") and field.endswith("]"):
        idx = int(field[6:-1])
        paths = rgi["paths"]
        assert isinstance(paths, list)
        if 0 <= idx < len(paths):
            return str(paths[idx])
    elif field.startswith("suspects["):
        rest = field[9:]
        idx_text, _, key = rest.partition("]")
        suspects = rgi["suspects"]
        assert isinstance(suspects, list)
        idx = int(idx_text)
        if 0 <= idx < len(suspects) and isinstance(suspects[idx], dict):
            item = suspects[idx]
            if key.startswith(".") and key[1:] in item:
                return str(item[key[1:]])
    elif field.startswith("cmds[") and field.endswith("]"):
        idx = int(field[5:-1])
        cmds = rgi["cmds"]
        assert isinstance(cmds, list)
        if 0 <= idx < len(cmds):
            return str(cmds[idx])
    elif field.startswith("timeline["):
        rest = field[9:]
        idx_text, _, key = rest.partition("]")
        timeline = rgi["timeline"]
        assert isinstance(timeline, list)
        idx = int(idx_text)
        if 0 <= idx < len(timeline) and isinstance(timeline[idx], dict):
            item = timeline[idx]
            if key.startswith(".") and key[1:] in item:
                return f"{key[1:]}={item[key[1:]]}"
    if field in ("level", "total", "caps", "test_flag"):
        return f"{field}={rgi[field]}"
    if field in ("host", "os_code", "wall", "incident_id", "agent_id", "schema"):
        return str(rgi[field])
    return ""


def _summary(
    rng: random.Random,
    verdict: str,
    prog: str,
    hypothesis: str,
    index: int | None = None,
) -> str:
    if verdict == "ransom_likely":
        templates = RANSOM_SUMMARY
    elif verdict == "benign_likely":
        templates = BENIGN_SUMMARY
    else:
        templates = UNCLEAR_SUMMARY
    template = templates[index % len(templates)] if index is not None else rng.choice(templates)
    values = {
        "prog": prog,
        "hyp": HYP_KO.get(hypothesis, "작업"),
        "i": josa(prog, "이"),
        "eun": josa(prog, "은"),
        "eul": josa(prog, "을"),
        "gwa": josa(prog, "과"),
        "ro": josa(prog, "로"),
    }
    return template.format_map(values)


def _steps(rng: random.Random, verdict: str, level: int) -> list[int]:
    if verdict == "ransom_likely":
        steps = [1, 2, 4, 5, 6, 7]
        if level >= 3 or rng.random() < 0.3:
            steps.append(3)
        return sorted(steps)
    if verdict == "benign_likely":
        return [8]
    return [5, 8] if rng.random() < 0.5 else [6, 8]


def build_gold(
    rgi: dict[str, object],
    truth: dict[str, object],
    rng: random.Random | None = None,
) -> dict[str, object]:
    if rng is None:
        rng = random.Random(0)
    verdict = str(truth["verdict"])
    default_hypothesis = "none" if verdict == "ransom_likely" else "other"
    hypothesis = str(truth.get("hypothesis", default_hypothesis))
    level = int(rgi["level"])  # type: ignore[arg-type]
    raw_fields = truth.get("evidence", [])
    fields = [str(x) for x in raw_fields] if isinstance(raw_fields, list) else []
    evidence: list[dict[str, str]] = []
    seen: set[str] = set()
    for field in fields:
        text = _field_value(rgi, field)
        if not text or field in seen:
            continue
        seen.add(field)
        evidence.append({"field": field, "text": text})
        if len(evidence) == 5:
            break
    for fallback in ("feat.mod_doc_60", "feat.create_60", "fam.F1", "paths[0]"):
        if len(evidence) >= 2:
            break
        if fallback in seen:
            continue
        text = _field_value(rgi, fallback)
        if text:
            evidence.append({"field": fallback, "text": text})
            seen.add(fallback)
    suspects = rgi.get("suspects")
    prog = "해당 프로그램"
    if isinstance(suspects, list) and suspects and isinstance(suspects[0], dict):
        image = str(suspects[0].get("image", ""))
        if image:
            prog = basename(image)
    summary_index = truth.get("summary_index")
    summary = _summary(
        rng,
        verdict,
        prog,
        hypothesis,
        int(summary_index) if isinstance(summary_index, int) else None,
    )
    if len(summary) > 400:
        summary = summary[:400]
    confidence = int(truth.get("confidence", 50))  # type: ignore[arg-type]
    return {
        "schema": "RGA1",
        "source": "template",
        "verdict": verdict,
        "benign_hypothesis": hypothesis,
        "evidence": evidence[:5],
        "summary_ko": summary,
        "next_steps": _steps(rng, verdict, level),
        "confidence": max(0, min(100, confidence)),
    }


make_gold = build_gold