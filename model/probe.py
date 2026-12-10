"""한 특징만으로 정상 실행과 공격 실행을 가르는 지름길을 찾는다."""

from __future__ import annotations

from typing import Any

import numpy as np
from sklearn.metrics import roc_auc_score

from .features import CONSTANT_FEATURES, FEATURE_NAMES
from .table import Table

# 실제 PC 에서도 같은 값이 나오는 이유. 없는 특징이 걸리면 상수로 고정한다.
EXPLANATIONS: dict[str, str] = {
    "mod_doc_10": "짧은 시간의 문서 수정량은 실제 공격·정상 작업 모두에서 나오는 행위 신호다.",
    "mod_doc_60": "문서 수정량은 실제 PC 에서도 대량 변환과 사람 작업을 가르는 기본 신호다.",
    "create_60": "파일 생성량은 실제 설치·압축 해제·공격 모두에서 관측된다.",
    "delete_60": "파일 삭제량은 실제 대량 삭제와 암호화 뒤 삭제에서 모두 커진다.",
    "rename_60": "이름 변경량은 실제 일괄 이름 변경과 랜섬웨어 확장자 변경에 공통이다.",
    "dirs_60": "건드린 폴더 수는 실제 공격이 여러 폴더를 훑을 때 커진다.",
    "exts_60": "랜섬웨어는 문서·사진·압축 등 여러 확장자를 한꺼번에 바꾼다. 실제 PC 에서도 정상 작업은 대개 한두 형식에 머문다.",
    "overflow_60": "사건 유실은 실제 수집기에서도 발생하며 공격 여부와 직접 같지 않다.",
    "mm_10": "매직이 깨진 파일 수는 실제 내용 파괴의 직접 증거다.",
    "mm_60": "매직이 깨진 파일 수는 실제 내용 파괴의 직접 증거다.",
    "mm_600": "매직이 깨진 파일 수는 실제 내용 파괴의 직접 증거다.",
    "mm_d24": "매직이 깨진 파일 수는 실제 내용 파괴의 직접 증거다.",
    "hient_low_60": "저엔트로피 문서가 고엔트로피로 바뀐 수는 실제 암호화의 직접 흔적이다.",
    "sampled_60": "내용 표본 수는 실제 수집량에 좌우되며 단독 판정 근거가 되기 어렵다.",
    "mm_permille_60": "표본 중 매직 파괴 비율은 실제 PC 에서도 내용 훼손 비율을 뜻한다.",
    "preexist_60": "기존 파일 변경 수는 실제 사용자 작업과 공격 모두에서 늘어난다.",
    "preexist_permille_60": "기존 파일 비율은 실제 파일 시스템 상태에서 계산된다.",
    "ent_head_avg_60": "머리 엔트로피 평균은 실제 파일 형식과 변환에 따라 달라진다.",
    "tail_bad_60": "압축 꼬리 훼손은 실제 부분 암호화의 직접 흔적이다.",
    "dblext_60": "이중 확장자 생성은 실제 랜섬웨어의 확장자 덧붙이기·위장 행동과 같다.",
    "newext_top_60": "모르는 확장자 집중은 실제 무작위 확장자rename 공격에서 나타난다.",
    "ren_doc2unk_60": "문서를 모르는 확장자로 바꾸는 행동은 실제 랜섬웨어rename과 같다.",
    "cdpair_60": "새 파일과 삭제의 짝은 실제 copy_delete 형 변환에서 생긴다.",
    "canary_hit_600": "미끼 파일 훼손은 실제 PC 에서도 사용자가 건드리지 않는 파일의 변경이다.",
    "canary_del_600": "미끼 파일 삭제는 실제 PC 에서도 비정상적인 행위다.",
    "note_max_60": "작은 협박문 점수는 실제 랜섬 노트 탐지 규칙과 같은 신호다.",
    "note_dirs_600": "여러 폴더에 퍼진 협박문은 실제 랜섬웨어의 노트 살포와 같다.",
    "inhibit_600": "복구 방해 명령은 실제 랜섬웨어의 공통 행동이다.",
    "proc_new_60": "프로세스 시작 수는 실제 PC 에서도 관측되는 행위 신호다.",
    "script_host_60": "스크립트 해석기 실행은 실제 공격·관리 작업 모두에서 나타난다.",
    "llm_ind_600": "로컬 LLM 표지는 실제 프로세스·연결 관측에서 나온 값이다.",
    "susp_wr_kbps": "에이전트 문맥값이며 합성 기록에는 없다.",
    "susp_age_s": "에이전트 문맥 시계이며 합성 기록에는 없다.",
    "susp_loc": "에이전트 문맥값이며 합성 기록에는 없다.",
    "mod_kb_60": "문서 쓰기량은 실제 대량 변환과 정상 저장을 함께 반영한다.",
    "ack_age_s": "사용자 확인 시각은 실제 제품의 확인 단추와 같은 사건에서 나온다.",
    "src_caps": "수집 능력은 시뮬레이터 흔적이므로 상수로 고정했다.",
    "elevated": "권한은 시뮬레이터 흔적이므로 상수로 고정했다.",
    "tamper_600": "자체 변조 표지는 실제 에이전트 보호 사건과 같은 신호다.",
    "hient_low_d24": "저엔트로피 문서가 고엔트로피로 바뀐 수는 실제 암호화의 직접 흔적이다.",
}


def _auc(labels: np.ndarray, values: np.ndarray) -> tuple[float, float, int]:
    if len(np.unique(labels)) < 2 or len(np.unique(values)) < 2:
        return 0.5, 0.5, 1
    raw_value: Any = roc_auc_score(labels, values)
    raw = float(raw_value)
    if raw < 0.5:
        return 1.0 - raw, raw, -1
    return raw, raw, 1


def run_probe(
    table: Table,
    train_run_indices: list[int],
    threshold: float = 0.95,
) -> dict[str, Any]:
    labels: list[int] = []
    maxima: list[np.ndarray] = []
    means: list[np.ndarray] = []
    for index in train_run_indices:
        rows = table.rows_by_run[index]
        if len(rows) == 0:
            continue
        block = table.x[rows]
        labels.append(table.runs[index].label)
        maxima.append(block.max(axis=0))
        means.append(block.mean(axis=0))

    y = np.asarray(labels, dtype=np.int8)
    max_matrix = np.asarray(maxima, dtype=np.float64)
    mean_matrix = np.asarray(means, dtype=np.float64)

    auc_max: dict[str, float] = {}
    auc_mean: dict[str, float] = {}
    flagged: list[dict[str, Any]] = []
    unexplained: list[str] = []
    for j, name in enumerate(FEATURE_NAMES):
        if len(y) == 0:
            sym_max = sym_mean = 0.5
            raw_max = raw_mean = 0.5
            direction = 1
        else:
            sym_max, raw_max, direction = _auc(y, max_matrix[:, j])
            sym_mean, raw_mean, _ = _auc(y, mean_matrix[:, j])
        auc_max[name] = sym_max
        auc_mean[name] = sym_mean
        best = max(sym_max, sym_mean)
        if best > threshold:
            fixed = j in CONSTANT_FEATURES
            explanation = EXPLANATIONS.get(name)
            if fixed:
                explanation = "상수 고정: " + CONSTANT_FEATURES[j][2]
            elif explanation is None:
                unexplained.append(name)
                explanation = "설명할 수 없어 학습에서 상수로 고정했다."
            flagged.append(
                {
                    "index": j,
                    "name": name,
                    "auc": best,
                    "auc_max": sym_max,
                    "auc_mean": sym_mean,
                    "raw_auc_max": raw_max,
                    "raw_auc_mean": raw_mean,
                    "direction": direction,
                    "fixed": fixed,
                    "explanation": explanation,
                }
            )
    return {
        "method": "run_max_mean_auc",
        "threshold": threshold,
        "runs": len(y),
        "auc_max": auc_max,
        "auc_mean": auc_mean,
        "flagged": flagged,
        "unexplained": unexplained,
    }
