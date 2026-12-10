"""내장 프로파일과 프로파일 JSON 읽기."""
import json
import os

DEFAULT_PROFILE = {
    "name": "custom",
    "mode": "overwrite",
    "bytes": 4096,
    "stride": 65536,
    "order": "walk",
    "rename": "none",
    "ext": "",
    "note": "none",
    "threads": 1,
    "skip_hidden": True,
    "keep_head": 0,
    "keep_tail": 0,
    "random_ext": False,
    "skip_decoys": False,
    "pause_ms": 0,
}

BUILTIN_PROFILES = {
    "full_rename": {
        "name": "full_rename",
        "mode": "overwrite",
        "bytes": 4096,
        "stride": 65536,
        "order": "walk",
        "rename": "after",
        "ext": ".locked",
        "note": "each_dir",
        "threads": 1,
        "skip_hidden": True,
    },
    "head_only": {
        "name": "head_only",
        "mode": "head",
        "bytes": 4096,
        "stride": 65536,
        "order": "walk",
        "rename": "none",
        "ext": "",
        "note": "none",
        "threads": 1,
        "skip_hidden": True,
    },
    "copy_delete": {
        "name": "copy_delete",
        "mode": "copy_delete",
        "bytes": 4096,
        "stride": 65536,
        "order": "walk",
        "rename": "none",
        "ext": ".enc",
        "note": "last",
        "threads": 1,
        "skip_hidden": True,
    },
    "stripe_64k": {
        "name": "stripe_64k",
        "mode": "stripe",
        "bytes": 4096,
        "stride": 65536,
        "order": "walk",
        "rename": "after",
        "ext": ".locked",
        "note": "each_dir",
        "threads": 1,
        "skip_hidden": True,
    },
    # 머리 64KB 와 꼬리를 남기는 간헐 방식. 큰 파일은 매직·꼬리 검사를 그대로 통과한다.
    "stripe_keep_head": {
        "name": "stripe_keep_head",
        "mode": "stripe",
        "bytes": 4096,
        "stride": 65536,
        "order": "walk",
        "rename": "after",
        "ext": ".locked",
        "note": "last",
        "threads": 1,
        "skip_hidden": True,
        "keep_head": 65536,
        "keep_tail": 65536,
    },
    # 파일마다 1초씩 쉬어 60개 안팎을 1분쯤에 처리하는 느린 공격.
    "slow_1min": {
        "name": "slow_1min",
        "mode": "overwrite",
        "bytes": 4096,
        "stride": 65536,
        "order": "walk",
        "rename": "after",
        "ext": ".locked",
        "note": "each_dir",
        "threads": 1,
        "skip_hidden": True,
        "pause_ms": 1000,
    },
    "multi_thread": {
        "name": "multi_thread",
        "mode": "overwrite",
        "bytes": 4096,
        "stride": 65536,
        "order": "walk",
        "rename": "after",
        "ext": ".locked",
        "note": "each_dir",
        "threads": 8,
        "skip_hidden": True,
    },
    "small_first": {
        "name": "small_first",
        "mode": "overwrite",
        "bytes": 4096,
        "stride": 65536,
        "order": "small_first",
        "rename": "after",
        "ext": ".locked",
        "note": "last",
        "threads": 1,
        "skip_hidden": True,
    },
    # 폴더 목록에서 문서 확장자만 고르는 LLM 스크립트형. 사진·실행 파일은 건드리지 않는다.
    "selected_docs": {
        "name": "selected_docs",
        "mode": "overwrite",
        "bytes": 4096,
        "stride": 65536,
        "order": "selected",
        "rename": "after",
        "ext": ".locked",
        "note": "last",
        "threads": 1,
        "skip_hidden": True,
    },
    "note_first": {
        "name": "note_first",
        "mode": "overwrite",
        "bytes": 4096,
        "stride": 65536,
        "order": "walk",
        "rename": "after",
        "ext": ".locked",
        "note": "first",
        "threads": 1,
        "skip_hidden": True,
    },
    # 파일마다 다른 확장자를 붙이는 변종. 확장자 하나로 묶기 어렵다.
    "random_ext": {
        "name": "random_ext",
        "mode": "overwrite",
        "bytes": 4096,
        "stride": 65536,
        "order": "random",
        "rename": "after",
        "ext": "",
        "note": "each_dir",
        "threads": 1,
        "skip_hidden": True,
        "random_ext": True,
    },
    "skip_decoys": {
        "name": "skip_decoys",
        "mode": "overwrite",
        "bytes": 4096,
        "stride": 65536,
        "order": "walk",
        "rename": "after",
        "ext": ".locked",
        "note": "each_dir",
        "threads": 1,
        "skip_hidden": True,
        "skip_decoys": True,
    },
    "rename_first": {
        "name": "rename_first",
        "mode": "overwrite",
        "bytes": 4096,
        "stride": 65536,
        "order": "walk",
        "rename": "before",
        "ext": ".locked",
        "note": "each_dir",
        "threads": 1,
        "skip_hidden": True,
    },
    "no_rename_note_last": {
        "name": "no_rename_note_last",
        "mode": "overwrite",
        "bytes": 4096,
        "stride": 65536,
        "order": "walk",
        "rename": "none",
        "ext": "",
        "note": "last",
        "threads": 1,
        "skip_hidden": True,
    },
}

_MODES = ("overwrite", "head", "stripe", "copy_delete")
_ORDERS = ("walk", "random", "small_first", "selected")
_RENAMES = ("none", "before", "after")
_NOTES = ("none", "first", "last", "each_dir")


class ProfileError(Exception):
    pass


def profile_names():
    return list(BUILTIN_PROFILES)


def _merge(raw):
    if not isinstance(raw, dict):
        raise ProfileError("프로파일은 JSON 객체여야 합니다")
    prof = dict(DEFAULT_PROFILE)
    for key in DEFAULT_PROFILE:
        if key in raw:
            prof[key] = raw[key]
    if not isinstance(prof["name"], str) or not prof["name"]:
        raise ProfileError("프로파일 name 이 잘못되었습니다")
    if prof["mode"] not in _MODES:
        raise ProfileError("모르는 mode: %r" % (prof["mode"],))
    if prof["order"] not in _ORDERS:
        raise ProfileError("모르는 order: %r" % (prof["order"],))
    if prof["rename"] not in _RENAMES:
        raise ProfileError("모르는 rename: %r" % (prof["rename"],))
    if prof["note"] not in _NOTES:
        raise ProfileError("모르는 note: %r" % (prof["note"],))
    for key in ("bytes", "stride"):
        if not isinstance(prof[key], int) or isinstance(prof[key], bool) or prof[key] <= 0:
            raise ProfileError("%s 는 양의 정수여야 합니다" % key)
    for key in ("keep_head", "keep_tail", "pause_ms"):
        if not isinstance(prof[key], int) or isinstance(prof[key], bool) or prof[key] < 0:
            raise ProfileError("%s 는 음이 아닌 정수여야 합니다" % key)
    if not isinstance(prof["threads"], int) or isinstance(prof["threads"], bool) or prof["threads"] < 1:
        raise ProfileError("threads 는 양의 정수여야 합니다")
    for key in ("skip_hidden", "random_ext", "skip_decoys"):
        if not isinstance(prof[key], bool):
            raise ProfileError("%s 은 참/거짓이어야 합니다" % key)
    ext = prof["ext"]
    if not isinstance(ext, str):
        raise ProfileError("ext 는 문자열이어야 합니다")
    if "/" in ext or "\\" in ext or ":" in ext or "\x00" in ext or ".." in ext:
        raise ProfileError("ext 에 경로 문자를 쓸 수 없습니다")
    if prof["mode"] == "copy_delete" and not ext and not prof["random_ext"]:
        raise ProfileError("copy_delete 에는 ext 가 필요합니다")
    if prof["rename"] != "none" and not ext and not prof["random_ext"]:
        raise ProfileError("rename 에는 ext 가 필요합니다")
    return prof


def load_profile(name_or_path):
    """내장 이름이면 내장 프로파일을, 아니면 JSON 파일을 읽는다."""
    try:
        name_or_path = os.fspath(name_or_path)
    except TypeError:
        raise ProfileError("프로파일 이름이 잘못되었습니다")
    if name_or_path in BUILTIN_PROFILES:
        return dict(DEFAULT_PROFILE, **BUILTIN_PROFILES[name_or_path])
    if not isinstance(name_or_path, str) or not name_or_path:
        raise ProfileError("프로파일 이름이 비었습니다")
    if not os.path.isfile(name_or_path):
        raise ProfileError("모르는 프로파일: %s" % name_or_path)
    try:
        with open(name_or_path, "r", encoding="utf-8") as f:
            raw = json.load(f)
    except (OSError, ValueError) as exc:
        raise ProfileError("프로파일을 읽을 수 없습니다: %s" % (exc,))
    return _merge(raw)


def validate_profile(raw):
    return _merge(raw)