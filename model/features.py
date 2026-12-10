"""C2 특징 이름과 학습 시 고정하는 문맥 특징."""

from __future__ import annotations

RG_NFEAT = 40
EVERY_MS = 250
LABEL_TAIL_MS = 60_000

# rgfeat 머리는 39 를 rsv 로 찍지만 C2 와 rg_feat.c 의 뜻은 hient_low_d24 다.
FEATURE_NAMES: tuple[str, ...] = (
    "mod_doc_10",
    "mod_doc_60",
    "create_60",
    "delete_60",
    "rename_60",
    "dirs_60",
    "exts_60",
    "overflow_60",
    "mm_10",
    "mm_60",
    "mm_600",
    "mm_d24",
    "hient_low_60",
    "sampled_60",
    "mm_permille_60",
    "preexist_60",
    "preexist_permille_60",
    "ent_head_avg_60",
    "tail_bad_60",
    "dblext_60",
    "newext_top_60",
    "ren_doc2unk_60",
    "cdpair_60",
    "canary_hit_600",
    "canary_del_600",
    "note_max_60",
    "note_dirs_600",
    "inhibit_600",
    "proc_new_60",
    "script_host_60",
    "llm_ind_600",
    "susp_wr_kbps",
    "susp_age_s",
    "susp_loc",
    "mod_kb_60",
    "ack_age_s",
    "src_caps",
    "elevated",
    "tamper_600",
    "hient_low_d24",
)

FEATURE_CAPS: tuple[int, ...] = (
    65535, 65535, 65535, 65535, 65535, 64, 32, 65535, 65535, 65535,
    65535, 65535, 65535, 65535, 1000, 65535, 1000, 2048, 65535, 65535,
    65535, 65535, 65535, 65535, 65535, 100, 64, 65535, 65535, 65535,
    65535, 1000000, 86400, 6, 2147483647, 86400, 127, 1, 65535, 65535,
)

# rgfeat 는 문맥을 0 으로 채운다. 실제 제품에서는 에이전트가 채우므로 학습 근거로 쓰지 않는다.
CONSTANT_FEATURES: dict[int, tuple[str, int, str]] = {
    31: ("susp_wr_kbps", 0, "에이전트 문맥값이며 합성 기록에는 없다"),
    32: ("susp_age_s", 0, "에이전트 문맥 시계이며 합성 기록에는 없다"),
    33: ("susp_loc", 0, "에이전트 문맥값이며 합성 기록에는 없다"),
    35: (
        "ack_age_s",
        86400,
        "합성 배경의 확인 시계 분포는 실제와 다를 수 있어 고정",
    ),
    36: ("src_caps", 0, "수집 능력은 시뮬레이터 흔적이므로 고정"),
    37: ("elevated", 0, "권한은 시뮬레이터 흔적이므로 고정"),
}

# 더 많은 내용 파괴가 점수를 낮추면 안 되는 특징.
MONOTONE_UP: dict[int, str] = {
    8: "mm_10",
    9: "mm_60",
    10: "mm_600",
    11: "mm_d24",
    12: "hient_low_60",
    14: "mm_permille_60",
    18: "tail_bad_60",
    23: "canary_hit_600",
    24: "canary_del_600",
    25: "note_max_60",
    26: "note_dirs_600",
    27: "inhibit_600",
    38: "tamper_600",
    39: "hient_low_d24",
}
