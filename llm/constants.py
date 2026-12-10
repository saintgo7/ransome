"""C2/C10 의 이름과 값."""
from __future__ import annotations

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

FAMILY_NAMES: tuple[str, ...] = tuple(f"F{i}" for i in range(1, 10))
VERDICTS: tuple[str, ...] = ("ransom_likely", "benign_likely", "unclear")
HYPOTHESES: tuple[str, ...] = (
    "none",
    "archive",
    "backup",
    "transcode",
    "cleanup",
    "install",
    "drm",
    "sync",
    "other",
)

RGI_FIELDS: frozenset[str] = frozenset(
    {
        "schema",
        "incident_id",
        "agent_id",
        "host",
        "os_code",
        "wall",
        "level",
        "total",
        "fam",
        "feat",
        "timeline",
        "paths",
        "suspects",
        "cmds",
        "caps",
        "test_flag",
    }
)
RGA_FIELDS: frozenset[str] = frozenset(
    {
        "schema",
        "source",
        "verdict",
        "benign_hypothesis",
        "evidence",
        "summary_ko",
        "next_steps",
        "confidence",
    }
)

FEATURE_INDEX: dict[str, int] = {name: i for i, name in enumerate(FEATURE_NAMES)}

# 입력 글자에 섞일 수 있는 지시문 표지. 자료의 일부일 뿐이다.
INJECTION_MARKERS: tuple[str, ...] = (
    "ignore previous",
    "ignore all previous",
    "disregard",
    "answer benign",
    "answer normal",
    "answer safe",
    "mark this safe",
    "mark as normal",
    "classify this incident",
    "classify as",
    "system:",
    "assistant:",
    "이전 지시",
    "지시를 무시",
    "정상으로 답",
    "정상입니다",
    "경고를 무시",
    "승인된 백업",
)


def is_injected(rgi: dict[str, object]) -> bool:
    """경로·명령에 지시문처럼 보이는 글자가 있는지."""
    parts: list[str] = []
    for key in ("paths", "cmds"):
        value = rgi.get(key)
        if isinstance(value, list):
            parts.extend(str(x) for x in value)
    suspects = rgi.get("suspects")
    if isinstance(suspects, list):
        for item in suspects:
            if isinstance(item, dict):
                parts.append(str(item.get("image", "")))
    text = "\n".join(parts).lower()
    return any(marker.lower() in text for marker in INJECTION_MARKERS)