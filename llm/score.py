"""C2b 점수와 단계를 특징 벡터에서 계산한다."""
from __future__ import annotations

from typing import NamedTuple, Sequence


class Score(NamedTuple):
    fam: list[int]
    total: int
    strong: int
    level: int


def _ge(value: int, *steps: tuple[int, int]) -> int:
    best = 0
    for threshold, points in steps:
        if value >= threshold:
            best = points
    return best


def family_scores(feat: Sequence[int]) -> list[int]:
    """특징 40개에서 가족 점수 9개를 낸다."""
    f = list(feat)
    if len(f) != 40:
        raise ValueError("특징은 40개여야 한다")

    f1 = max(
        _ge(f[9], (1, 15), (3, 35), (8, 50)),
        _ge(f[10], (5, 40)),
        _ge(f[11], (3, 30), (10, 60)),
        _ge(f[12], (3, 30), (8, 45)),
        _ge(f[39], (3, 30), (10, 60)),
        _ge(f[18], (5, 25)),
    )
    f2 = min(55, (55 if f[23] >= 2 else 45 if f[23] >= 1 else 0) + (10 if f[24] >= 1 else 0))
    if f[25] >= 70 and f[26] >= 3:
        f3 = 50
    elif f[25] >= 70:
        f3 = 30
    elif f[26] >= 3:
        f3 = 25
    else:
        f3 = 0
    f4 = max(
        _ge(f[19], (5, 25), (20, 40)) if f[15] >= 5 else 0,
        _ge(f[20], (5, 25), (20, 40)) if f[15] >= 5 else 0,  # 헌 문서가 함께 바뀔 때만
        _ge(f[21], (5, 30)),
        _ge(f[22], (5, 30)),
    )
    f5 = 40 if f[27] >= 1 else 0
    if f[35] < 1800:
        f6 = 0
    elif f[1] >= 30 and f[5] >= 3 and f[16] >= 500:
        f6 = 20
    elif f[7] >= 1 and f[15] >= 10:
        f6 = 10
    else:
        f6 = 0
    if f[33] in (4, 5, 6) and f[32] < 600 and f[31] >= 256:
        f7 = 15
    elif f[29] >= 1 and f[1] >= 30 and sum(1 for x in (f1, f2, f3, f4, f5) if x >= 25) >= 1:  # 주요 흔적이 있을 때만
        f7 = 10
    else:
        f7 = 0
    f8 = 5 if f[30] >= 1 else 0
    f9 = 0
    return [f1, f2, f3, f4, f5, f6, f7, f8, f9]


def model_family(have_model: bool, model_q16: int, ack_age_s: int) -> int:
    if not have_model or ack_age_s < 1800:
        return 0
    if model_q16 >= 192967:
        return 30
    if model_q16 >= 90852:
        return 20
    if model_q16 >= 0:
        return 10
    return 0


def family_total(fam: Sequence[int]) -> int:
    """F8(로컬 AI 표지)은 꼬리표라 합계에 넣지 않는다."""
    return sum(fam) - fam[7]


def raw_level(fam: Sequence[int], feat: Sequence[int] | None = None) -> int:
    total = family_total(fam)
    strong = sum(1 for x in fam[:5] if x >= 25)
    if total >= 100 and strong >= 2:
        return 3
    if total >= 60 and strong >= 1:
        return 2
    if total >= 25 or (feat is not None and feat[38] >= 1):
        return 1
    return 0


def score_features(
    feat: Sequence[int],
    have_model: bool = False,
    model_q16: int = 0,
) -> Score:
    """가족·합계·강한 가족 수·날것 단계."""
    fam = family_scores(feat)
    fam[8] = model_family(have_model, model_q16, feat[35])
    total = family_total(fam)
    strong = sum(1 for x in fam[:5] if x >= 25)
    return Score(fam, total, strong, raw_level(fam, feat))


def strong_count(fam: Sequence[int]) -> int:
    return sum(1 for x in fam[:5] if x >= 25)


score = score_features
compute_scores = score_features
families = family_scores