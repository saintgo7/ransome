"""이름·경로·조사·JSONL 보조."""
from __future__ import annotations

import json
import random
from pathlib import Path
from typing import Iterable, Sequence

ACCOUNTING = (
    "거래명세서",
    "세금계산서",
    "매출전표",
    "급여대장",
    "원천징수이행상황",
    "재무제표",
    "결산보고서",
    "견적서",
    "발주서",
    "입금확인서",
    "매입매출장",
    "비용청구서",
)
SCHOOL = (
    "생활기록부",
    "성적표",
    "출석부",
    "가정통신문",
    "수업자료",
    "학적부",
    "상담일지",
    "봉사활동실적",
)
FACTORY = (
    "설비점검일지",
    "작업지시서",
    "공정검사표",
    "생산일보",
    "불량분석보고서",
    "금형관리대장",
    "안전점검표",
    "출하검사성적서",
)
CLINIC = (
    "진료차트",
    "처방전",
    "검사결과지",
    "환자명부",
    "수납영수증",
    "진료기록부",
    "임상검사보고서",
)
PHOTO = ("가족사진", "행사사진", "제품사진", "증명사진", "여행사진", "졸업사진", "동창회")
VIDEO = ("홍보영상", "설치영상", "강의녹화", "현장영상", "제품시연", "회의녹화")
DOC_EXTS = ("docx", "xlsx", "pptx", "pdf", "hwp", "hwpx", "doc", "xls", "ppt", "txt", "csv")
PHOTO_EXTS = ("jpg", "jpeg", "png", "bmp", "tif", "psd")
VIDEO_EXTS = ("mp4", "mov", "avi", "m4a", "wav")
ARCHIVE_EXTS = ("zip", "7z", "rar")
RANDOM_EXTS = ("locked", "crypted", "enc", "crypt", "aes", "xor", "lock", "ryk")
NOTE_NAMES = (
    "README_RESTORE.txt",
    "HOW_TO_DECRYPT.txt",
    "복구방법.txt",
    "파일복구안내.txt",
    "RECOVER_FILES.html",
    "읽어보세요.txt",
)
VENDORS = (
    ("Douzone", "SmartA", "SmartA.exe"),
    ("Hancom", "HOffice", "Hwp.exe"),
    ("AhnLab", "V3Lite", "V3Lite.exe"),
    ("Fasoo", "Fasoo DRM", "FDRM.exe"),
    ("Eastsoft", "ALZip", "ALZip.exe"),
    ("INCA", "nProtect", "nProtect.exe"),
    ("Somansa", "Privacy", "Privacy.exe"),
    ("Jiransoft", "OfficeKeeper", "OfficeKeeper.exe"),
)
PEOPLE = ("김민준", "이서연", "박도현", "최지우", "정하은", "강현우", "윤소영", "임준서")


def josa(word: str, kind: str) -> str:
    """은/는, 이/가, 을/를, 과/와, 으로/로."""
    if not word:
        return {"은": "은", "이": "이", "을": "을", "과": "과", "로": "으로"}[kind]
    ch = word[-1]
    code = ord(ch)
    if 0xAC00 <= code <= 0xD7A3:
        has = (code - 0xAC00) % 28 != 0
        rieul = (code - 0xAC00) % 28 == 8
    elif ch.isdigit():
        has = ch in "013678"
        rieul = ch == "1"
    elif ch.isascii() and ch.isalpha():
        has = ch.lower() not in "aeiou"
        rieul = ch.lower() == "l"
    else:
        has = False
        rieul = False
    if kind == "은":
        return "은" if has else "는"
    if kind == "이":
        return "이" if has else "가"
    if kind == "을":
        return "을" if has else "를"
    if kind == "과":
        return "과" if has else "와"
    if kind == "로":
        return "으로" if has and not rieul else "로"
    raise ValueError(kind)


def basename(path: str) -> str:
    return path.replace("/", "\\").rsplit("\\", 1)[-1]


def win(*parts: str) -> str:
    return "\\".join(p.strip("\\") for p in parts if p)


def user_root(rng: random.Random) -> str:
    drive = rng.choice(("C:", "C:", "C:", "D:"))
    return win(drive, "Users", "%U%")


def doc_name(rng: random.Random, ext: str | None = None) -> str:
    group = rng.choice((ACCOUNTING, SCHOOL, FACTORY, CLINIC))
    stem = rng.choice(group)
    style = rng.randrange(5)
    if style == 0:
        stem = f"{stem}_{rng.choice(PEOPLE)}"
    elif style == 1:
        stem = f"{stem}_{rng.randrange(2018, 2027)}"
    elif style == 2:
        stem = f"{stem}_{rng.randrange(1, 13):02d}월"
    elif style == 3:
        stem = f"{rng.randrange(1, 4)}학년_{stem}"
    else:
        stem = f"{stem}_v{rng.randrange(1, 10)}"
    return f"{stem}.{ext or rng.choice(DOC_EXTS)}"


def doc_dir(rng: random.Random) -> str:
    kind = rng.randrange(6)
    root = user_root(rng)
    if kind == 0:
        return win(root, "Documents", "경영지원", f"{rng.randrange(2024, 2027)}년")
    if kind == 1:
        return win(root, "Desktop", "학교", f"{rng.randrange(1, 4)}학년", f"{rng.randrange(1, 11)}반")
    if kind == 2:
        return win(root, "Documents", "생산관리", f"라인{rng.randrange(1, 6)}")
    if kind == 3:
        return win(root, "Documents", "진료", f"{rng.randrange(1, 13):02d}월")
    if kind == 4:
        return win(root, rng.choice(("Downloads", "Desktop", "Documents")), "자료")
    return win(root, "Documents", "회계", f"{rng.randrange(2020, 2027)}")


def doc_path(rng: random.Random, ext: str | None = None, suffix: str = "") -> str:
    name = doc_name(rng, ext)
    if suffix:
        name = f"{name}.{suffix}"
    return win(doc_dir(rng), name)


def random_stem(rng: random.Random) -> str:
    alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
    return "".join(rng.choice(alphabet) for _ in range(rng.randrange(5, 11)))


def random_ext(rng: random.Random) -> str:
    if rng.random() < 0.55:
        return rng.choice(RANDOM_EXTS)
    return "".join(rng.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(rng.randrange(3, 8)))


def json_dumps(value: object) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True)


def write_jsonl(path: Path, rows: Iterable[dict[str, object]]) -> None:
    with path.open("w", encoding="utf-8", newline="\n") as handle:
        for row in rows:
            handle.write(json_dumps(row) + "\n")


def read_jsonl(path: Path) -> list[dict[str, object]]:
    rows: list[dict[str, object]] = []
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if line:
                value = json.loads(line)
                if not isinstance(value, dict):
                    raise ValueError(f"{path}: 줄이 객체가 아님")
                rows.append(value)
    return rows


def pick_weighted(rng: random.Random, items: Sequence[tuple[str, int]]) -> str:
    total = sum(weight for _, weight in items)
    point = rng.randrange(total)
    for value, weight in items:
        point -= weight
        if point < 0:
            return value
    return items[-1][0]