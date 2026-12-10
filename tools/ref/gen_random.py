#!/usr/bin/env python3
"""계약에 맞는 무작위 .rgl 사건 파일을 만든다."""

from __future__ import annotations

import argparse
import random
import sys
from typing import Optional, Sequence

if __package__:
    from .rg_ref import (
        Event, EXT_DOC, EXT_LOWENT, F_CANARY, F_CANARY_BAD, F_DOC,
        F_DOUBLE_EXT, F_EXCLUDED, F_LOWENT, F_MAGIC_BAD, F_MAGIC_OK, F_PREEXIST,
        F_REMOVABLE, F_SAMPLED, F_SMALLTEXT, F_TAIL_BAD, KIND_CMD_INHIBIT,
        KIND_CREATE, KIND_DELETE, KIND_MODIFY, KIND_NET_LLM, KIND_OVERFLOW,
        KIND_PROC_EXIT, KIND_PROC_START, KIND_RENAME, KIND_SELF_TAMPER,
        KIND_TICK, KIND_USER_ACK, class_ext_id, double_ext, ext_id_for_name,
        fnv1a, normalize_path, split_path, write_rgl,
    )
else:
    from rg_ref import (
        Event, EXT_DOC, EXT_LOWENT, F_CANARY, F_CANARY_BAD, F_DOC,
        F_DOUBLE_EXT, F_EXCLUDED, F_LOWENT, F_MAGIC_BAD, F_MAGIC_OK, F_PREEXIST,
        F_REMOVABLE, F_SAMPLED, F_SMALLTEXT, F_TAIL_BAD, KIND_CMD_INHIBIT,
        KIND_CREATE, KIND_DELETE, KIND_MODIFY, KIND_NET_LLM, KIND_OVERFLOW,
        KIND_PROC_EXIT, KIND_PROC_START, KIND_RENAME, KIND_SELF_TAMPER,
        KIND_TICK, KIND_USER_ACK, class_ext_id, double_ext, ext_id_for_name,
        fnv1a, normalize_path, split_path, write_rgl,
    )

DIRS = [
    "C:\\Users\\minsu\\Documents",
    "C:\\Users\\minsu\\Pictures",
    "C:\\Users\\Public\\문서",
    "D:\\자료실",
    "E:\\백업",
    "D:\\🎬 작업",
]

BASE_NAMES = [
    "report.docx", "a.xlsx", "photo.jpg", "data.hwp", "deck.pptx",
    "note.txt", "archive.zip", "table.csv", "image.png", "memo.rtf",
    "계약서.docx", "사진.jpeg", "소리.m4a", "그림.bmp", "책.pdf",
]

NOTE_NAMES = ["README.txt", "HOW_TO_DECRYPT.txt", "복구 안내.txt"]


def _path_in(directory: str, name: str) -> str:
    return directory + "\\" + name if directory else name


def make_event(rng: random.Random, t_ms: int, path: str, kind: int, seq: int,
               old_path: Optional[str] = None, extra_flags: int = 0,
               aux: int = 0, high_ent: bool = False) -> Event:
    parent, name, stem, ext = split_path(path)
    dir_hash = fnv1a(normalize_path(parent))
    name_hash = fnv1a(normalize_path(name))
    stem_hash = fnv1a(normalize_path(stem))
    ext_hash = fnv1a(normalize_path(ext)) if ext else 0
    ext_id = ext_id_for_name(ext) if ext else 0
    if kind == KIND_RENAME and old_path is not None:
        old_ext = split_path(old_path)[3]
        ext2_id = ext_id_for_name(old_ext) if old_ext else 0
    else:
        second = split_path(stem)[3] if stem else ""
        ext2_id = ext_id_for_name(second) if second else 0

    flags = extra_flags
    cls = class_ext_id(kind, ext_id, ext2_id)
    if EXT_DOC.get(cls, 0):
        flags |= F_DOC
    if EXT_LOWENT.get(cls, 0):
        flags |= F_LOWENT
    if double_ext(path):
        flags |= F_DOUBLE_EXT

    if high_ent:
        ent_head = rng.randrange(1600, 2049)
        ent_max = rng.randrange(1920, 2049)
    elif rng.random() < 0.2:
        ent_head = 0xFFFF
        ent_max = 0xFFFF
    else:
        ent_head = rng.randrange(0, 2049)
        ent_max = rng.randrange(0, 2049)

    size_roll = rng.random()
    if size_roll < 0.05:
        size = 0
    elif size_roll < 0.10:
        size = 0xFFFFFFFF
    else:
        size = rng.randrange(1, 8 * 1024 * 1024)

    return Event(
        t_ms=t_ms & 0xFFFFFFFF,
        kind=kind,
        src=rng.randrange(1, 9),
        flags=flags & 0xFFFF,
        dir_hash=dir_hash,
        name_hash=name_hash,
        stem_hash=stem_hash,
        ext_hash=ext_hash,
        ext_id=ext_id,
        ext2_id=ext2_id,
        size=size,
        ent_head=ent_head,
        ent_max=ent_max,
        pid=rng.randrange(0, 5000),
        aux=aux & 0xFFFF,
        seq=seq & 0xFFFF,
        rsv=0,
    )


def _random_file(rng: random.Random, pool: list[str]) -> str:
    if pool and rng.random() < 0.7:
        return rng.choice(pool)
    path = _path_in(rng.choice(DIRS), rng.choice(BASE_NAMES))
    if path not in pool:
        pool.append(path)
    return path


def _new_locked_path(rng: random.Random, original: str) -> str:
    parent, name, _, _ = split_path(original)
    suffix = rng.choice(["locked", "enc", "crypt", "zepto"])
    return _path_in(parent, name + "." + suffix)


def generate(seed: int, count: int) -> list[Event]:
    rng = random.Random(seed)
    events: list[Event] = []
    pool: list[str] = []
    seq = 0
    # 일부러 되감김 근처에서 시작한다.
    t = 0xFFFFFFFF - rng.randrange(0, 300000)

    kinds = [
        KIND_CREATE, KIND_MODIFY, KIND_DELETE, KIND_RENAME, KIND_OVERFLOW,
        KIND_PROC_START, KIND_PROC_EXIT, KIND_CMD_INHIBIT, KIND_NET_LLM,
        KIND_USER_ACK, KIND_SELF_TAMPER, KIND_TICK,
    ]
    for kind in kinds:
        if len(events) >= count:
            break
        path = _random_file(rng, pool)
        old = path if kind == KIND_RENAME else None
        if kind == KIND_RENAME:
            path = _new_locked_path(rng, path)
        events.append(make_event(rng, t, path, kind, seq, old_path=old))
        seq += 1
        t += rng.randrange(0, 3)

    while len(events) < count:
        roll = rng.random()
        if roll < 0.10:
            burst = rng.randrange(5, 40)
            for _ in range(burst):
                path = _random_file(rng, pool)
                kind = rng.choice([KIND_CREATE, KIND_MODIFY, KIND_DELETE,
                                   KIND_RENAME])
                old = path if kind == KIND_RENAME else None
                if kind == KIND_RENAME:
                    path = _new_locked_path(rng, path)
                    pool.append(path)
                events.append(make_event(rng, t, path, kind, seq,
                                         old_path=old,
                                         extra_flags=F_PREEXIST
                                         if rng.random() < 0.5 else 0,
                                         high_ent=rng.random() < 0.3))
                seq += 1
                t += rng.randrange(0, 4)
        elif roll < 0.18:
            t += rng.randrange(2000, 180000)
        elif roll < 0.24:
            t += rng.randrange(60000, 3500000000)
        elif roll < 0.36:
            late = rng.randrange(0, 7001)
            path = _random_file(rng, pool)
            kind = rng.choice([KIND_CREATE, KIND_MODIFY, KIND_DELETE,
                               KIND_RENAME])
            old = path if kind == KIND_RENAME else None
            if kind == KIND_RENAME:
                path = _new_locked_path(rng, path)
                pool.append(path)
            events.append(make_event(rng, (t - late) & 0xFFFFFFFF, path, kind,
                                     seq, old_path=old,
                                     extra_flags=F_PREEXIST
                                     if rng.random() < 0.5 else 0))
            seq += 1
        elif roll < 0.46:
            directory = rng.choice(DIRS)
            base = rng.choice(["report.docx", "a.xlsx", "photo.jpg",
                               "data.hwp", "deck.pptx"])
            original = _path_in(directory, base)
            locked = _new_locked_path(rng, original)
            create_flags = rng.choice([0, F_MAGIC_BAD, F_TAIL_BAD,
                                       F_MAGIC_BAD | F_SAMPLED,
                                       F_MAGIC_BAD | F_TAIL_BAD | F_SAMPLED])
            if rng.random() < 0.4:
                create_flags |= F_PREEXIST
            if rng.random() < 0.5:
                events.append(make_event(rng, t, locked, KIND_CREATE, seq,
                                         extra_flags=create_flags,
                                         high_ent=rng.random() < 0.5))
                seq += 1
                t += rng.randrange(0, 1500)
                events.append(make_event(rng, t, original, KIND_DELETE, seq,
                                         extra_flags=F_PREEXIST))
                seq += 1
            else:
                events.append(make_event(rng, t, original, KIND_DELETE, seq,
                                         extra_flags=F_PREEXIST))
                seq += 1
                t += rng.randrange(0, 1500)
                events.append(make_event(rng, t, locked, KIND_CREATE, seq,
                                         extra_flags=create_flags,
                                         high_ent=rng.random() < 0.5))
                seq += 1
            pool.append(locked)
            t += rng.randrange(0, 20)
        elif roll < 0.54:
            path = _random_file(rng, pool)
            for _ in range(rng.randrange(2, 5)):
                new_path = _new_locked_path(rng, path)
                events.append(make_event(
                    rng, t, new_path, KIND_RENAME, seq, old_path=path,
                    extra_flags=F_PREEXIST if rng.random() < 0.4 else 0,
                    high_ent=rng.random() < 0.3))
                seq += 1
                path = new_path
                pool.append(path)
                t += rng.randrange(10, 1000)
        elif roll < 0.62:
            name = rng.choice(NOTE_NAMES)
            path = _path_in(rng.choice(DIRS), name)
            kind = rng.choice([KIND_CREATE, KIND_MODIFY])
            events.append(make_event(rng, t, path, kind, seq,
                                     extra_flags=F_SMALLTEXT,
                                     aux=rng.randrange(40, 101)))
            seq += 1
            t += rng.randrange(0, 20)
        elif roll < 0.68:
            path = _random_file(rng, pool)
            kind = rng.choice([KIND_MODIFY, KIND_RENAME, KIND_DELETE])
            flags = F_CANARY
            old = None
            if kind == KIND_MODIFY:
                flags |= F_CANARY_BAD
            elif kind == KIND_RENAME:
                old = path
                path = _new_locked_path(rng, path)
                pool.append(path)
            events.append(make_event(rng, t, path, kind, seq, old_path=old,
                                     extra_flags=flags))
            seq += 1
            t += rng.randrange(0, 20)
        elif roll < 0.74:
            path = _random_file(rng, pool)
            events.append(make_event(rng, t, path, KIND_MODIFY, seq,
                                     extra_flags=F_EXCLUDED |
                                     (F_MAGIC_BAD if rng.random() < 0.5 else 0)
                                     | F_PREEXIST))
            seq += 1
            t += rng.randrange(0, 20)
        else:
            path = _random_file(rng, pool)
            kind = rng.choice([KIND_CREATE, KIND_MODIFY, KIND_DELETE,
                               KIND_RENAME])
            old = path if kind == KIND_RENAME else None
            if kind == KIND_RENAME:
                path = _new_locked_path(rng, path)
                pool.append(path)
            extra = 0
            if rng.random() < 0.4:
                extra |= F_PREEXIST
            if rng.random() < 0.3:
                extra |= F_SAMPLED | F_MAGIC_BAD
            if rng.random() < 0.2:
                extra |= F_TAIL_BAD
            if rng.random() < 0.2:
                extra |= F_REMOVABLE
            events.append(make_event(rng, t, path, kind, seq, old_path=old,
                                     extra_flags=extra,
                                     high_ent=rng.random() < 0.4))
            seq += 1
            t += rng.randrange(10, 500)

    events = events[:count]

    # 모든 종류와 플래그가 한 번은 나오게 한다.
    if events:
        for kind in range(1, 13):
            if not any(ev.kind == kind for ev in events):
                events[rng.randrange(len(events))].kind = kind
        for bit in range(13):
            mask = 1 << bit
            if any(ev.flags & mask for ev in events):
                continue
            victim = events[rng.randrange(len(events))]
            victim.flags |= mask
            if mask == F_CANARY_BAD:
                victim.flags |= F_CANARY
            if mask == F_MAGIC_OK:
                victim.flags |= F_SAMPLED
        for ev in events:
            if ev.flags & (F_MAGIC_BAD | F_MAGIC_OK | F_TAIL_BAD):
                ev.flags |= F_SAMPLED
            if ev.flags & F_CANARY_BAD:
                ev.flags |= F_CANARY
            if ev.flags & F_SAMPLED:
                if ev.ent_head == 0xFFFF:
                    ev.ent_head = 0
                if ev.ent_max == 0xFFFF:
                    ev.ent_max = 0
    return events


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="무작위 .rgl 생성기")
    parser.add_argument("out", help="출력 .rgl 파일")
    parser.add_argument("--seed", type=int, default=0)
    parser.add_argument("--n", type=int, default=2000)
    args = parser.parse_args(argv)
    if args.n < 0:
        parser.error("--n 은 음수가 될 수 없다")
    write_rgl(args.out, generate(args.seed, args.n))
    return 0


if __name__ == "__main__":
    sys.exit(main())