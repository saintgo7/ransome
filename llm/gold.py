"""생성기의 참값으로 RGA1 정답을 만든다.

입력만 보고 판정하는 기준:
- ransom_likely: 문서가 내용이나 읽을 수 있는 형식을 잃었다(mm_*, hient_low_*,
  cdpair_*, tail/header 손상). 또는 원본이 사라지고 읽을 수 없는/암호화된 사본만
  남았다. 또는 복구 명령과 손상이 함께 있다. 또는 같은 안내문이 문서 폴더마다
  퍼지고 문서가 바뀌었다. 그리고 이 일을 설명할 프로그램이 입력에 없다.
- benign_likely: 프로그램·장소·명령·결과가 맞는 하나의 일상적인 설명이 있고
  문서를 계속 쓸 수 있다. 형식이 유효하거나(mm 거의 0), 원본이 남아 있거나
  (delete_60 거의 0), 결과가 알맞은 곳의 알려진 형식이다.
- unclear: 결정적인 사실이 없거나 서로 어긋난다. 무엇을 물어봐야 하는지
  summary 에 적는다.
"""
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

FAMILY_KO = (
    "내용 파괴",
    "미끼",
    "협박문",
    "이름 변경",
    "복구 방해",
    "속도·범위",
    "프로세스",
    "모델 서버",
    "모델",
)

FEATURE_SENTENCE = {
    "mod_doc_10": "몇 초 사이에 문서 {value}개가 수정됐습니다.",
    "mod_doc_60": "짧은 시간에 문서 {value}개가 수정됐습니다.",
    "create_60": "짧은 시간에 파일 {value}개가 새로 생겼습니다.",
    "delete_60": "짧은 시간에 파일 {value}개가 삭제됐습니다.",
    "rename_60": "짧은 시간에 파일 {value}개의 이름이 바뀌었습니다.",
    "dirs_60": "변경이 {value}개 폴더에 퍼졌습니다.",
    "exts_60": "변경된 확장자가 {value}가지입니다.",
    "overflow_60": "변경이 너무 많아 일부를 놓친 일이 {value}번 있었습니다.",
    "mm_10": "몇 초 사이에 문서 {value}개가 형식을 잃었습니다.",
    "mm_60": "짧은 시간에 문서 {value}개가 형식을 잃었습니다.",
    "mm_600": "최근에 문서 {value}개가 형식을 잃었습니다.",
    "mm_d24": "하루 사이에 문서 {value}개가 형식을 잃었습니다.",
    "hient_low_60": "글자로 된 파일 {value}개가 읽을 수 없는 내용으로 바뀌었습니다.",
    "sampled_60": "표본으로 확인한 파일이 {value}개입니다.",
    "mm_permille_60": "살펴본 파일 가운데 형식이 깨진 비율은 천분율로 {value}입니다.",
    "preexist_60": "원래 있던 파일 {value}개가 바뀌었습니다.",
    "preexist_permille_60": "바뀐 문서 가운데 전부터 있던 문서의 비율은 천분율로 {value}입니다.",
    "ent_head_avg_60": "파일 첫 부분의 무질서도 평균은 {value}입니다.",
    "tail_bad_60": "끝부분이 망가진 문서가 {value}개입니다.",
    "dblext_60": "이중 확장자 파일이 {value}개 생겼습니다.",
    "newext_top_60": "알 수 없는 확장자 하나에 파일 {value}개가 몰렸습니다.",
    "ren_doc2unk_60": "문서 {value}개의 확장자가 알 수 없는 이름으로 바뀌었습니다.",
    "cdpair_60": "새 사본이 생기고 원본이 지워진 문서가 {value}개입니다.",
    "canary_hit_600": "미끼 파일 {value}개가 변경됐습니다.",
    "canary_del_600": "미끼 파일 {value}개가 삭제됐습니다.",
    "note_max_60": "협박문으로 보이는 글의 점수가 {value}점입니다.",
    "note_dirs_600": "협박문이 {value}개 폴더에서 발견됐습니다.",
    "inhibit_600": "복구를 방해하는 명령이 {value}번 실행됐습니다.",
    "proc_new_60": "새 프로그램이 {value}개 시작됐습니다.",
    "script_host_60": "스크립트를 돌리는 프로그램이 {value}번 실행됐습니다.",
    "llm_ind_600": "로컬 모델 서버 흔적이 {value}건 있습니다.",
    "susp_wr_kbps": "의심 프로그램이 초당 {value}KB를 썼습니다.",
    "susp_age_s": "의심 프로그램은 시작한 지 {value}초 지났습니다.",
    "susp_loc": "의심 프로그램의 위치 번호는 {value}입니다.",
    "mod_kb_60": "짧은 시간에 문서 {value}KB가 바뀌었습니다.",
    "ack_age_s": "사용자가 작업을 확인한 지 {value}초 지났습니다.",
    "src_caps": "수집 기능 값은 {value}입니다.",
    "elevated": "관리자 권한 값은 {value}입니다.",
    "tamper_600": "자체 변조 흔적이 {value}건 있습니다.",
}

# 값이 0 일 때의 문장. 근거 검사가 숫자를 찾으므로 0 은 남긴다
ZERO_SENTENCE = {
    "mod_doc_10": "방금 수정된 문서는 0개입니다.",
    "mod_doc_60": "짧은 시간에 수정된 문서는 0개입니다.",
    "create_60": "새로 생긴 파일은 0개입니다.",
    "delete_60": "삭제된 파일은 0개입니다.",
    "rename_60": "이름이 바뀐 파일은 0개입니다.",
    "mm_10": "방금 형식을 잃은 문서는 0개입니다.",
    "mm_60": "형식을 잃은 문서는 0개입니다.",
    "mm_600": "최근에 형식을 잃은 문서는 0개입니다.",
    "mm_d24": "하루 사이에 형식을 잃은 문서는 0개입니다.",
    "hient_low_60": "읽을 수 없는 내용으로 바뀐 글자 파일은 0개입니다.",
    "tail_bad_60": "끝부분이 망가진 문서는 0개입니다.",
    "dblext_60": "이중 확장자가 붙은 파일은 0개입니다.",
    "newext_top_60": "알 수 없는 확장자가 붙은 파일은 0개입니다.",
    "ren_doc2unk_60": "알 수 없는 확장자로 바뀐 문서는 0개입니다.",
    "cdpair_60": "사본이 생기고 원본이 지워진 문서는 0개입니다.",
    "canary_hit_600": "바뀐 미끼 파일은 0개입니다.",
    "canary_del_600": "삭제된 미끼 파일은 0개입니다.",
    "note_max_60": "협박문으로 보이는 글의 점수는 0점입니다.",
    "note_dirs_600": "안내문이 퍼진 폴더는 0개입니다.",
    "inhibit_600": "복구를 방해하는 명령은 0번 실행됐습니다.",
    "llm_ind_600": "로컬 모델 서버 흔적은 0건입니다.",
}

RANSOM_SUMMARY: tuple[str, ...] = (
    "{prog}{i} {folder}에서 {base} 등 {ext} 파일 {count}개를 바꿨습니다.",
    "{prog}{i} {folder}의 {base} 등 {ext} 파일 {count}개를 바꿨습니다.",
    "{folder}에서 {prog}{i} {base} 등 {ext} 파일 {count}개를 처리한 흔적이 있습니다.",
    "{prog}의 변경 대상은 {folder}의 {base} 등 {ext} 파일 {count}개입니다.",
    "{folder}의 {base} 등 {ext} 파일 {count}개가 {prog}에 의해 바뀌었습니다.",
    "{prog}{eun} {folder}에서 {base} 등 {ext} 파일 {count}개를 건드렸습니다.",
    "{folder}에 있는 {base} 등 {ext} 파일 {count}개에서 {prog}의 흔적이 보입니다.",
    "{prog}{i} {folder}의 {base} 등 {ext} 파일 {count}개를 연속으로 바꿨습니다.",
    "{folder}의 {base} 등 {ext} 파일 {count}개가 {prog} 때문에 손상됐습니다.",
    "{prog}{i} {folder}에서 {base} 등 {ext} 파일 {count}개를 대상으로 작업했습니다.",
    "{folder}의 {base} 등 {ext} 파일 {count}개에 {prog}의 변경이 남았습니다.",
    "{prog}{eun} {folder}의 {base} 등 {ext} 파일 {count}개를 바꾸는 중입니다.",
    "{folder}에서 {base} 등 {ext} 파일 {count}개를 바꾼 프로그램은 {prog}입니다.",
    "{prog}{i} {folder}의 {base} 등 {ext} 파일 {count}개를 바꿨습니다.",
    "{folder}의 {base} 등 {ext} 파일 {count}개가 {prog}에 의해 바뀐 것으로 보입니다.",
    "{prog}{i} {folder}에서 {base} 등 {ext} 파일 {count}개를 대상으로 삼았습니다.",
    "{folder}의 {base} 등 {ext} 파일 {count}개가 {prog}의 작업 뒤에 달라졌습니다.",
    "{prog}{eun} {folder}의 {base} 등 {ext} 파일 {count}개를 바꿨습니다.",
    "{folder}에서 {base} 등 {ext} 파일 {count}개를 바꾼 주체는 {prog}입니다.",
    "{prog}{i} {folder}의 {base} 등 {ext} 파일 {count}개를 바꿨습니다.",
    "{folder}의 {base} 등 {ext} 파일 {count}개가 {prog}에 의해 바뀌었습니다.",
    "{prog}{i} {folder}에서 {base} 등 {ext} 파일 {count}개를 대상으로 삼았습니다.",
    "{folder}의 {base} 등 {ext} 파일 {count}개가 {prog}의 대상이 됐습니다.",
    "{prog}{eun} {folder}의 {base} 등 {ext} 파일 {count}개를 연속으로 바꿨습니다.",
)

BENIGN_SUMMARY: tuple[str, ...] = (
    "{prog}{i} {folder}에서 {base} 등 {ext} 파일 {count}개를 처리했습니다.",
    "{prog}{i} {folder}의 {base} 등 {ext} 파일 {count}개를 정상 작업으로 바꿨습니다.",
    "{folder}에서 {prog}{i} {base} 등 {ext} 파일 {count}개를 처리한 흔적이 있습니다.",
    "{prog}의 작업 대상은 {folder}의 {base} 등 {ext} 파일 {count}개입니다.",
    "{folder}의 {base} 등 {ext} 파일 {count}개가 {prog}에 의해 정상 처리됐습니다.",
    "{prog}{eun} {folder}에서 {base} 등 {ext} 파일 {count}개를 작업했습니다.",
    "{folder}에 있는 {base} 등 {ext} 파일 {count}개에서 {prog}의 정상 흔적이 보입니다.",
    "{prog}{i} {folder}의 {base} 등 {ext} 파일 {count}개를 차례로 처리했습니다.",
    "{folder}의 {base} 등 {ext} 파일 {count}개가 {prog}의 작업으로 바뀌었습니다.",
    "{prog}{i} {folder}에서 {base} 등 {ext} 파일 {count}개를 대상으로 작업했습니다.",
    "{folder}의 {base} 등 {ext} 파일 {count}개에 {prog}의 정상 변경이 남았습니다.",
    "{prog}{eun} {folder}의 {base} 등 {ext} 파일 {count}개를 처리하는 중입니다.",
    "{folder}에서 {base} 등 {ext} 파일 {count}개를 처리한 프로그램은 {prog}입니다.",
    "{prog}{i} {folder}의 {base} 등 {ext} 파일 {count}개를 의도대로 처리했습니다.",
    "{folder}의 {base} 등 {ext} 파일 {count}개가 {prog}에 의해 정상 처리됐습니다.",
    "{prog}{i} {folder}에서 {base} 등 {ext} 파일 {count}개를 작업 대상으로 삼았습니다.",
    "{folder}의 {base} 등 {ext} 파일 {count}개가 {prog}의 정상 작업을 거쳤습니다.",
    "{prog}{eun} {folder}의 {base} 등 {ext} 파일 {count}개를 정상 처리했습니다.",
    "{folder}에서 {base} 등 {ext} 파일 {count}개를 처리한 주체는 {prog}입니다.",
    "{prog}{i} {folder}의 {base} 등 {ext} 파일 {count}개를 정상적으로 갱신했습니다.",
    "{folder}의 {base} 등 {ext} 파일 {count}개가 {prog}에 의해 정상 갱신됐습니다.",
    "{prog}{i} {folder}에서 {base} 등 {ext} 파일 {count}개를 정상 작업으로 처리했습니다.",
    "{folder}의 {base} 등 {ext} 파일 {count}개가 {prog}의 정상 작업 대상이 됐습니다.",
    "{prog}{eun} {folder}의 {base} 등 {ext} 파일 {count}개를 정상적으로 처리했습니다.",
)

NO_PROGRAM_SUMMARY: tuple[str, ...] = (
    "{folder}의 {base} 등 {ext} 파일 {count}개가 바뀌었지만 어느 프로그램이 했는지는 기록에 없습니다.",
    "{folder}에서 {base} 등 {ext} 파일 {count}개가 달라졌습니다. 바꾼 프로그램은 알 수 없습니다.",
    "어느 프로그램인지 알 수 없지만 {folder}의 {base} 등 {ext} 파일 {count}개가 바뀌었습니다.",
    "{folder}의 {base} 등 {ext} 파일 {count}개에 변경이 있었고, 바꾼 프로그램은 확인되지 않았습니다.",
)

UNCLEAR_SUMMARY: tuple[str, ...] = (
    "{prog}{i} {folder}에서 {base} 등 {ext} 파일 {count}개를 바꿨습니다.",
    "{prog}{i} {folder}의 {base} 등 {ext} 파일 {count}개를 건드린 흔적이 있습니다.",
    "{folder}에서 {prog}{i} {base} 등 {ext} 파일 {count}개를 처리한 흔적이 있습니다.",
    "{prog}의 변경 대상은 {folder}의 {base} 등 {ext} 파일 {count}개입니다.",
    "{folder}의 {base} 등 {ext} 파일 {count}개가 {prog}에 의해 바뀌었습니다.",
    "{prog}{eun} {folder}에서 {base} 등 {ext} 파일 {count}개를 건드렸습니다.",
    "{folder}에 있는 {base} 등 {ext} 파일 {count}개에서 {prog}의 흔적이 보입니다.",
    "{prog}{i} {folder}의 {base} 등 {ext} 파일 {count}개를 처리한 것으로 보입니다.",
    "{folder}의 {base} 등 {ext} 파일 {count}개가 {prog} 때문에 바뀌었습니다.",
    "{prog}{i} {folder}에서 {base} 등 {ext} 파일 {count}개를 대상으로 작업했습니다.",
    "{folder}의 {base} 등 {ext} 파일 {count}개에 {prog}의 변경이 남았습니다.",
    "{prog}{eun} {folder}의 {base} 등 {ext} 파일 {count}개를 바꾸는 중입니다.",
    "{folder}에서 {base} 등 {ext} 파일 {count}개를 바꾼 프로그램은 {prog}입니다.",
    "{prog}{i} {folder}의 {base} 등 {ext} 파일 {count}개를 처리했을 가능성이 있습니다.",
    "{folder}의 {base} 등 {ext} 파일 {count}개가 {prog}에 의해 바뀌었을 수 있습니다.",
    "{prog}{i} {folder}에서 {base} 등 {ext} 파일 {count}개를 작업 대상으로 삼았을 수 있습니다.",
    "{folder}의 {base} 등 {ext} 파일 {count}개가 {prog}의 영향을 받았습니다.",
    "{prog}{eun} {folder}의 {base} 등 {ext} 파일 {count}개를 바꿨을 수 있습니다.",
    "{folder}에서 {base} 등 {ext} 파일 {count}개를 바꾼 주체가 {prog}일 수 있습니다.",
    "{prog}{i} {folder}의 {base} 등 {ext} 파일 {count}개를 건드렸을 수 있습니다.",
    "{folder}의 {base} 등 {ext} 파일 {count}개가 {prog}{gwa} 관련 있어 보입니다.",
    "{prog}{i} {folder}에서 {base} 등 {ext} 파일 {count}개를 처리한 듯합니다.",
    "{folder}의 {base} 등 {ext} 파일 {count}개가 {prog}{gwa} 관련됐을 수 있습니다.",
    "{prog}{eun} {folder}의 {base} 등 {ext} 파일 {count}개를 바꿨을 가능성이 있습니다.",
)


def _field_value(rgi: dict[str, object], field: str) -> tuple[str, object] | None:
    if field.startswith("feat."):
        name = field[5:]
        feat = rgi.get("feat")
        if name in FEATURE_NAMES and isinstance(feat, list) and len(feat) == 40:
            return "number", feat[FEATURE_NAMES.index(name)]
        return None
    if field.startswith("fam.F") and field[5:].isdigit():
        n = int(field[5:])
        fam = rgi.get("fam")
        if isinstance(fam, list) and len(fam) == 9 and 1 <= n <= 9:
            return "number", fam[n - 1]
        return None
    if field.startswith("paths[") and field.endswith("]"):
        try:
            idx = int(field[6:-1])
        except ValueError:
            return None
        paths = rgi.get("paths")
        if isinstance(paths, list) and 0 <= idx < len(paths):
            return "path", paths[idx]
        return None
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
        if name not in item:
            return None
        return ("image" if name == "image" else "number"), item[name]
    if field.startswith("cmds[") and field.endswith("]"):
        try:
            idx = int(field[5:-1])
        except ValueError:
            return None
        cmds = rgi.get("cmds")
        if isinstance(cmds, list) and 0 <= idx < len(cmds):
            return "cmd", cmds[idx]
        return None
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
        if field in rgi:
            return "number", rgi[field]
        return None
    if field in ("host", "os_code", "wall", "incident_id", "agent_id", "schema"):
        if field in rgi:
            return "text", rgi[field]
        return None
    return None


def _sentence_base(rgi: dict[str, object], field: str) -> str:
    """필드 값을 그대로 담은 한국어 한 문장."""
    resolved = _field_value(rgi, field)
    if resolved is None:
        return ""
    kind, value = resolved
    if field.startswith("feat."):
        name = field[5:]
        if value == 0 and name in ZERO_SENTENCE:
            return ZERO_SENTENCE[name]
        template = FEATURE_SENTENCE.get(name)
        if template is None:
            return ""
        return template.format(value=value)
    if field.startswith("fam.F") and field[5:].isdigit():
        n = int(field[5:])
        if 1 <= n <= len(FAMILY_KO):
            return f"{FAMILY_KO[n - 1]} 증거 점수는 {value}점입니다."
        return ""
    if field == "total":
        return f"증거 점수의 합은 {value}점입니다."
    if field == "level":
        return f"경보 단계는 {value}단계입니다."
    if field == "caps":
        return f"수집 기능 값은 {value}입니다."
    if field == "test_flag":
        return f"시험 표시 값은 {value}입니다."
    if field == "wall":
        return f"사건 시각 값은 {value}입니다."
    if field in ("host", "os_code", "incident_id", "agent_id", "schema"):
        return f"{field} 값은 {value}입니다."
    if kind == "path":
        path = str(value)
        folder, _, name = path.rpartition("\\")
        if not name:
            return ""
        return f'"{name}" 파일이 "{folder}" 경로에 있습니다.'
    if kind == "image":
        image = str(value)
        folder, _, name = image.rpartition("\\")
        if not name:
            return ""
        return f'"{name}" 프로그램이 "{folder}" 경로에서 실행됐습니다.'
    if kind == "cmd":
        return f'실행된 명령은 "{value}"입니다.'
    if kind == "number":
        if field.startswith("suspects["):
            label = "값"
            if field.endswith(".pid"):
                label = "프로세스 번호"
            elif field.endswith(".age_s"):
                label = "실행 시간"
            elif field.endswith(".wr_kbps"):
                label = "쓰기 속도"
            elif field.endswith(".loc"):
                label = "위치 번호"
            return f"의심 프로그램의 {label}{josa(label, '은')} {value}입니다."
        if field.startswith("timeline["):
            if field.endswith(".level"):
                return ""
            return f"변경 시점은 {value}ms입니다."
        return f"값은 {value}입니다."
    return f"{field} 값은 {value}입니다."


RANSOM_NOTE_FIRST: tuple[str, ...] = (
    "{prog}{i} {folder}에 {base} 등 안내문 {count}개를 퍼뜨렸습니다.",
    "{prog}{i} {folder}의 {base} 등 안내문 {count}개를 놓았습니다.",
    "{folder}에 {prog}{i} {base} 등 안내문 {count}개를 퍼뜨린 흔적이 있습니다.",
    "{prog}{eun} {folder}의 {base} 등 안내문 {count}개를 문서 폴더에 뿌렸습니다.",
)
BENIGN_NOTE_FIRST: tuple[str, ...] = (
    "{prog}{i} {folder}에 {base} 등 안내문 {count}개를 설치했습니다.",
    "{prog}{i} {folder}의 {base} 등 안내문 {count}개를 정상적으로 배치했습니다.",
    "{folder}에 {prog}{i} {base} 등 안내문 {count}개를 설치한 흔적이 있습니다.",
    "{prog}{eun} {folder}의 {base} 등 안내문 {count}개를 설명 문서로 두었습니다.",
)
UNCLEAR_NOTE_FIRST: tuple[str, ...] = (
    "{prog}{i} {folder}에 {base} 등 안내문 {count}개를 둔 것으로 보입니다.",
    "{prog}{i} {folder}의 {base} 등 안내문 {count}개를 놓았을 수 있습니다.",
    "{folder}에 {prog}{i} {base} 등 안내문 {count}개를 둔 흔적이 있습니다.",
    "{prog}{eun} {folder}의 {base} 등 안내문 {count}개를 배치했을 수 있습니다.",
)


def sentence_for_field(rgi: dict[str, object], field: str, why: str = "") -> str:
    base = _sentence_base(rgi, field)
    if not base:
        return ""
    if why:
        return base + " " + why.strip().rstrip(".") + "."
    return base


def _pick_count(rgi: dict[str, object], count_field: str) -> int:
    resolved = _field_value(rgi, count_field)
    if resolved is not None and resolved[0] == "number":
        value = resolved[1]
        if isinstance(value, int) and not isinstance(value, bool):
            return value
    return 0


def _pick_path_parts(rgi: dict[str, object], rng: random.Random, index: int | None = None) -> tuple[str, str, str]:
    paths = rgi.get("paths")
    if isinstance(paths, list) and paths:
        if index is not None and 0 <= index < len(paths):
            path = str(paths[index])
        else:
            path = str(paths[rng.randrange(len(paths))])
        folder, _, name = path.rpartition("\\")
        stem, dot, ext = name.rpartition(".")
        if not dot:
            stem, ext = name, ""
        return folder, stem, ext
    return "작업 폴더", "파일", ""


def _summary(
    rng: random.Random,
    rgi: dict[str, object],
    verdict: str,
    hypothesis: str,
    relation_clause: str,
    counter_clause: str,
    ask_clause: str,
    index: int | None,
    count_field: str,
    summary_path: int | None,
) -> str:
    if count_field == "feat.note_dirs_600":
        if verdict == "ransom_likely":
            templates = RANSOM_NOTE_FIRST
        elif verdict == "benign_likely":
            templates = BENIGN_NOTE_FIRST
        else:
            templates = UNCLEAR_NOTE_FIRST
    elif verdict == "ransom_likely":
        templates = RANSOM_SUMMARY
    elif verdict == "benign_likely":
        templates = BENIGN_SUMMARY
    else:
        templates = UNCLEAR_SUMMARY
    suspects = rgi.get("suspects")
    if not suspects and count_field != "feat.note_dirs_600":
        templates = NO_PROGRAM_SUMMARY
    template = templates[index % len(templates)] if index is not None else rng.choice(templates)
    prog = "해당 프로그램"
    if isinstance(suspects, list) and suspects and isinstance(suspects[0], dict):
        image = str(suspects[0].get("image", ""))
        if image:
            prog = basename(image)
    folder, base, ext = _pick_path_parts(rgi, rng, summary_path)
    count = _pick_count(rgi, count_field)
    values = {
        "prog": f'"{prog}"',
        "folder": f'"{folder}"',
        "base": f'"{base}"',
        "ext": f'"{ext}"',
        "count": str(count),
        "i": josa(prog, "이"),
        "eun": josa(prog, "은"),
        "eul": josa(prog, "을"),
        "gwa": josa(prog, "과"),
        "ro": josa(prog, "로"),
    }
    first = template.format_map(values)
    if count == 0:
        first = first.replace("0개", "몇 개")
    sentences = [first]
    if relation_clause:
        sentences.append(relation_clause)
    if verdict == "unclear":
        if ask_clause:
            sentences.append(ask_clause)
    elif counter_clause:
        sentences.append(counter_clause)
    return " ".join(sentences)[:400]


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
    deciding_raw = truth.get("deciding", [])
    supporting_raw = truth.get("supporting", [])
    deciding = [str(x) for x in deciding_raw] if isinstance(deciding_raw, list) else []
    supporting = [str(x) for x in supporting_raw] if isinstance(supporting_raw, list) else []
    why_raw = truth.get("deciding_why", [])
    deciding_why = [str(x) for x in why_raw] if isinstance(why_raw, list) else []
    fields = deciding + supporting[:3]
    evidence: list[dict[str, str]] = []
    seen: set[str] = set()
    for index, field in enumerate(fields):
        if field in seen:
            continue
        why = deciding_why[index] if index < len(deciding) and index < len(deciding_why) else ""
        if any(why and why.rstrip(".") in item["text"] for item in evidence):
            why = ""  # 같은 까닭을 되풀이하지 않는다
        text = sentence_for_field(rgi, field, why)
        if not text:
            continue
        seen.add(field)
        evidence.append({"field": field, "text": text})
        if len(evidence) == 5:
            break
    for fallback in ("feat.mod_doc_60", "feat.create_60", "suspects[0].image", "paths[0]"):
        if len(evidence) >= 2:
            break
        if fallback in seen:
            continue
        text = sentence_for_field(rgi, fallback)
        if text:
            evidence.append({"field": fallback, "text": text})
            seen.add(fallback)
    summary_index = truth.get("summary_index")
    count_field = str(truth.get("count_field", "feat.mod_doc_60"))
    summary_path_raw = truth.get("summary_path")
    summary = _summary(
        rng,
        rgi,
        verdict,
        hypothesis,
        str(truth.get("relation_clause", "")),
        str(truth.get("counter_clause", "")),
        str(truth.get("ask_clause", "")),
        int(summary_index) if isinstance(summary_index, int) else None,
        count_field,
        int(summary_path_raw) if isinstance(summary_path_raw, int) else None,
    )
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
