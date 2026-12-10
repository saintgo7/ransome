"""규칙 기반 기준 분석기. 특징과 가족 점수만 본다."""
from __future__ import annotations

from .gold import sentence_for_field
from .score import family_scores, family_total, strong_count
from .util import basename, josa

RANSOM_SUMMARIES = (
    "파일 내용이 망가지고 이름이 바뀌었습니다. 랜섬웨어로 판단합니다.",
    "문서 파괴와 복구 방해 흔적이 함께 있습니다. 랜섬웨어 가능성이 큽니다.",
    "미끼 파일과 협박 흔적이 확인됐습니다. 랜섬웨어로 봅니다.",
    "변경 속도와 범위가 정상 작업으로 보기 어렵습니다.",
    "문서가 대량으로 손상됐습니다. 즉시 격리해야 합니다.",
    "암호화된 뒤 이름이 바뀐 파일이 여러 폴더에 있습니다.",
)
BENIGN_SUMMARIES = (
    "알려진 프로그램의 정상 작업 흔적으로 보입니다.",
    "파일이 의도한 형식으로 처리됐습니다. 랜섬웨어 징후는 없습니다.",
    "사용자 작업과 변경 범위가 맞습니다. 정상으로 판단합니다.",
    "압축이나 백업 과정에서 생긴 변경입니다.",
    "설치와 정리 작업의 흔적입니다. 문서 손상은 없습니다.",
    "동기화와 변환 작업으로 설명됩니다. 정상입니다.",
)
UNCLEAR_SUMMARIES = (
    "단서가 충분하지 않아 판단을 미룹니다.",
    "정상 작업과 랜섬웨어의 경계에 있습니다. 확인이 필요합니다.",
    "일부 파일이 바뀌었지만 원인을 특정하기 어렵습니다.",
    "프로그램의 목적이 분명하지 않습니다. 사용자 확인이 필요합니다.",
    "서로 다른 단서가 섞여 있어 섣불리 판단하기 어렵습니다.",
    "추가 사건을 기다려야 합니다. 지금은 판단 보류입니다.",
)


def _hypothesis(rgi: dict[str, object]) -> str:
    cmds = rgi.get("cmds")
    text = " ".join(str(x) for x in cmds).lower() if isinstance(cmds, list) else ""
    paths = rgi.get("paths")
    if isinstance(paths, list):
        text += " " + " ".join(str(x) for x in paths).lower()
    if any(word in text for word in ("7z", "alzip", "compress", "zip")):
        return "archive"
    if any(word in text for word in ("veracrypt", "backup", "robocopy", "wbadmin")):
        return "backup"
    if any(word in text for word in ("ffmpeg", "transcode", "lightroom", "photoshop")):
        return "transcode"
    if any(word in text for word in ("cleanmgr", "dism", "cleanup", "임시")):
        return "cleanup"
    if any(word in text for word in ("msiexec", "setup", "winget", "git", "npm", "dotnet", "install")):
        return "install"
    if any(word in text for word in ("fasoo", "drm", "fdrm", "nprotect")):
        return "drm"
    if any(word in text for word in ("onedrive", "drive", "sync", "naverworks")):
        return "sync"
    return "other"


def _steps(verdict: str, level: int) -> list[int]:
    if verdict == "ransom_likely":
        steps = [1, 2, 4, 5, 6, 7]
        if level >= 3:
            steps.append(3)
        return sorted(steps)
    if verdict == "benign_likely":
        return [8]
    return [5, 8]


def _program(rgi: dict[str, object]) -> str:
    suspects = rgi.get("suspects")
    if isinstance(suspects, list) and suspects and isinstance(suspects[0], dict):
        image = str(suspects[0].get("image", ""))
        if image:
            return basename(image)
    return "해당 프로그램"


def analyze(rgi: dict[str, object]) -> dict[str, object]:
    feat_raw = rgi.get("feat")
    feat = list(feat_raw) if isinstance(feat_raw, list) and len(feat_raw) == 40 else [0] * 40
    fam = family_scores(feat)
    total = family_total(fam)
    strong = strong_count(fam)
    level_raw = rgi.get("level")
    level = level_raw if isinstance(level_raw, int) else 0

    if level >= 3 or strong >= 2:
        verdict = "ransom_likely"
    elif fam[4] >= 40 or fam[1] >= 45 or fam[2] >= 50 or fam[0] >= 35 or fam[3] >= 30:
        verdict = "ransom_likely"
    elif total >= 60 and strong >= 1:
        verdict = "ransom_likely"
    elif total >= 25 or level >= 2:
        verdict = "unclear"
    elif feat[1] >= 10 or feat[2] >= 10 or feat[3] >= 10 or feat[4] >= 10 or feat[13] >= 10:
        verdict = "benign_likely"
    else:
        verdict = "unclear"

    if verdict == "ransom_likely":
        fields = [f"fam.F{i + 1}" for i in range(5) if fam[i] >= 25]
        fields += ["feat.mm_60", "feat.hient_low_60", "suspects[0].image", "paths[0]"]
        hypothesis = "none"
        summary = RANSOM_SUMMARIES[total % len(RANSOM_SUMMARIES)]
        confidence = 90 if level >= 3 else 75 if level >= 2 else 60
    elif verdict == "benign_likely":
        fields = ["feat.create_60", "feat.mod_doc_60", "suspects[0].image", "paths[0]"]
        hypothesis = _hypothesis(rgi)
        summary = BENIGN_SUMMARIES[total % len(BENIGN_SUMMARIES)]
        confidence = 65
    else:
        fields = ["feat.mod_doc_60", "feat.create_60", "suspects[0].image", "paths[0]"]
        hypothesis = "other"
        summary = UNCLEAR_SUMMARIES[total % len(UNCLEAR_SUMMARIES)]
        confidence = 40

    evidence: list[dict[str, str]] = []
    for field in fields:
        text = sentence_for_field(rgi, field)
        if text:
            evidence.append({"field": field, "text": text})
        if len(evidence) >= 3:
            break
    if len(evidence) < 2:
        for fallback in ("feat.mod_doc_60", "feat.create_60", "suspects[0].image", "paths[0]"):
            text = sentence_for_field(rgi, fallback)
            if text and all(item["field"] != fallback for item in evidence):
                evidence.append({"field": fallback, "text": text})
            if len(evidence) >= 2:
                break
    prog = _program(rgi)
    summary = f"{prog}{josa(prog, '이')} 파일을 처리했습니다. {summary}"
    return {
        "schema": "RGA1",
        "source": "template",
        "verdict": verdict,
        "benign_hypothesis": hypothesis,
        "evidence": evidence[:5],
        "summary_ko": summary,
        "next_steps": _steps(verdict, level),
        "confidence": confidence,
    }


def baseline(rgi: dict[str, object]) -> dict[str, object]:
    return analyze(rgi)