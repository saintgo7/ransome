#!/usr/bin/env python3
"""RGF1 기준 모형. C1·C2·C2b 계약을 그대로 실행한 것이다."""

from __future__ import annotations

import argparse
import struct
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator, Optional, Sequence

RG_NFEAT = 40

KIND_CREATE = 1
KIND_MODIFY = 2
KIND_DELETE = 3
KIND_RENAME = 4
KIND_OVERFLOW = 5
KIND_PROC_START = 6
KIND_PROC_EXIT = 7
KIND_CMD_INHIBIT = 8
KIND_NET_LLM = 9
KIND_USER_ACK = 10
KIND_SELF_TAMPER = 11
KIND_TICK = 12

F_SAMPLED = 1 << 0
F_MAGIC_BAD = 1 << 1
F_MAGIC_OK = 1 << 2
F_DOUBLE_EXT = 1 << 3
F_PREEXIST = 1 << 4
F_CANARY = 1 << 5
F_DOC = 1 << 6
F_LOWENT = 1 << 7
F_TAIL_BAD = 1 << 8
F_EXCLUDED = 1 << 9
F_REMOVABLE = 1 << 10
F_SMALLTEXT = 1 << 11
F_CANARY_BAD = 1 << 12

EVENT_SIZE = 48
RGL_HEADER_SIZE = 16
_EVENT = struct.Struct("<IBBHIIIIHHIHHIHHI")
_RGL = struct.Struct("<4sHHII")


def _load_ext_table() -> tuple[dict[int, int], dict[int, int], dict[str, int]]:
    here = Path(__file__).resolve()
    table: Optional[Path] = None
    for base in here.parents:
        cand = base / "contracts" / "ext.tsv"
        if cand.is_file():
            table = cand
            break
    if table is None:
        raise FileNotFoundError("contracts/ext.tsv 를 찾을 수 없다")
    doc: dict[int, int] = {}
    lowent: dict[int, int] = {}
    ids: dict[str, int] = {}
    for line in table.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split("\t")
        if len(parts) < 4:
            continue
        ext_id = int(parts[0])
        ids[parts[1]] = ext_id
        doc[ext_id] = int(parts[2])
        lowent[ext_id] = int(parts[3])
    return doc, lowent, ids


EXT_DOC, EXT_LOWENT, EXT_IDS = _load_ext_table()
BMP_EXT_ID = EXT_IDS.get("bmp", 0)


def _ascii_lower(text: str) -> str:
    return "".join(chr(ord(ch) + 32) if "A" <= ch <= "Z" else ch for ch in text)


def fnv1a(data: bytes) -> int:
    h = 2166136261
    for byte in data:
        h ^= byte
        h = (h * 16777619) & 0xFFFFFFFF
    return h


def normalize_path(path: str) -> bytes:
    text = path.replace("/", "\\")
    text = text.rstrip("\\")
    raw = text.encode("utf-8")
    return bytes(byte + 32 if 0x41 <= byte <= 0x5A else byte for byte in raw)


def fnv1a_path(path: str) -> int:
    return fnv1a(normalize_path(path))


def _split_name(name: str) -> tuple[str, str]:
    """(stem, ext). 점으로 시작하는 단일 요소와 끝 점은 확장자가 없다."""
    dot = name.rfind(".")
    if dot <= 0 or dot == len(name) - 1:
        return name, ""
    return name[:dot], name[dot + 1:]


def split_path(path: str) -> tuple[str, str, str, str]:
    """(부모, 마지막 요소, stem, 마지막 확장자). 구분자는 '\\' 로 맞춘다."""
    text = path.replace("/", "\\").rstrip("\\")
    cut = text.rfind("\\")
    if cut >= 0:
        parent, name = text[:cut], text[cut + 1:]
    else:
        parent, name = "", text
    stem, ext = _split_name(name)
    return parent, name, stem, ext


def path_hashes(path: str) -> tuple[int, int, int, int]:
    """C1 의 dir_hash, name_hash, stem_hash, ext_hash."""
    parent, name, stem, ext = split_path(path)
    return (
        fnv1a(normalize_path(parent)),
        fnv1a(normalize_path(name)),
        fnv1a(normalize_path(stem)),
        fnv1a(normalize_path(ext)) if ext else 0,
    )


def ext_id_for_name(ext: str) -> int:
    return EXT_IDS.get(_ascii_lower(ext), 0)


_MAGIC_KNOWN_EXTS = {
    "zip", "docx", "xlsx", "pptx", "hwpx", "jar", "doc", "xls", "ppt",
    "hwp", "msi", "pdf", "jpg", "jpeg", "png", "gif", "mp4", "mov", "m4a",
}
_DOUBLE_EXT_TRAILERS = {"bak", "tmp", "part", "crdownload", "old", "gz", "7z"}


def double_ext(path: str) -> bool:
    """rg_magic 의 rg_double_ext 와 같은 뜻."""
    _, _, stem, ext = split_path(path)
    if not ext or len(ext) > 16:
        return False
    _, inner = _split_name(stem)
    if not inner:
        return False
    ext_l = _ascii_lower(ext)
    inner_l = _ascii_lower(inner)
    if inner_l not in _MAGIC_KNOWN_EXTS:
        return False
    if ext_l in _MAGIC_KNOWN_EXTS or ext_l in _DOUBLE_EXT_TRAILERS:
        return False
    return True


@dataclass
class Event:
    t_ms: int = 0
    kind: int = 0
    src: int = 0
    flags: int = 0
    dir_hash: int = 0
    name_hash: int = 0
    stem_hash: int = 0
    ext_hash: int = 0
    ext_id: int = 0
    ext2_id: int = 0
    size: int = 0
    ent_head: int = 0xFFFF
    ent_max: int = 0xFFFF
    pid: int = 0
    aux: int = 0
    seq: int = 0
    rsv: int = 0

    def pack(self) -> bytes:
        return _EVENT.pack(
            self.t_ms & 0xFFFFFFFF, self.kind & 0xFF, self.src & 0xFF,
            self.flags & 0xFFFF, self.dir_hash & 0xFFFFFFFF,
            self.name_hash & 0xFFFFFFFF, self.stem_hash & 0xFFFFFFFF,
            self.ext_hash & 0xFFFFFFFF, self.ext_id & 0xFFFF,
            self.ext2_id & 0xFFFF, self.size & 0xFFFFFFFF,
            self.ent_head & 0xFFFF, self.ent_max & 0xFFFF,
            self.pid & 0xFFFFFFFF, self.aux & 0xFFFF, self.seq & 0xFFFF,
            self.rsv & 0xFFFFFFFF,
        )

    @classmethod
    def unpack(cls, data: bytes) -> "Event":
        return cls(*_EVENT.unpack(data))


def pack_event(ev: Event) -> bytes:
    return ev.pack()


def unpack_event(data: bytes) -> Event:
    if len(data) != EVENT_SIZE:
        raise ValueError("사건 기록은 48바이트여야 한다")
    return Event.unpack(data)


def read_rgl(path: str | Path) -> list[Event]:
    raw = Path(path).read_bytes()
    if len(raw) < RGL_HEADER_SIZE:
        raise ValueError("rgl 머리가 짧다")
    magic, version, rec_size = _RGL.unpack_from(raw, 0)[:3]
    if magic != b"RGL1" or version != 1 or rec_size != EVENT_SIZE:
        raise ValueError("rgl 머리가 올바르지 않다")
    body = raw[RGL_HEADER_SIZE:]
    if len(body) % EVENT_SIZE:
        raise ValueError("rgl 기록 크기가 맞지 않다")
    return [Event.unpack(body[off:off + EVENT_SIZE])
            for off in range(0, len(body), EVENT_SIZE)]


def write_rgl(path: str | Path, events: Sequence[Event]) -> None:
    with open(path, "wb") as handle:
        handle.write(_RGL.pack(b"RGL1", 1, EVENT_SIZE, 0, 0))
        for ev in events:
            handle.write(ev.pack())


def class_ext_id(kind: int, ext_id: int, ext2_id: int) -> int:
    """DOC·LOWENT 의 기준이 되는 분류 확장자 번호."""
    if kind == KIND_RENAME:
        return ext2_id
    return ext_id if ext_id != 0 else ext2_id


def rg_event_class_ext(ev: Event) -> int:
    return class_ext_id(ev.kind, ev.ext_id, ev.ext2_id)


class Clock:
    """uint32 GetTickCount 를 되감김 없이 늘인 논리 시각."""

    def __init__(self) -> None:
        self.started = False
        self.latest_raw = 0
        self.latest_abs = 0

    def advance(self, t_ms: int) -> tuple[int, bool, bool]:
        """(논리 시각, 늦은 사건인가, 전체 초기화인가)."""
        t_ms &= 0xFFFFFFFF
        if not self.started:
            self.started = True
            self.latest_raw = t_ms
            self.latest_abs = 0
            return 0, False, True
        delta = (t_ms - self.latest_raw) & 0xFFFFFFFF
        if delta < 0x80000000:
            self.latest_abs += delta
            self.latest_raw = t_ms
            return self.latest_abs, False, False
        back = (self.latest_raw - t_ms) & 0xFFFFFFFF
        if back <= 5000:
            return self.latest_abs - back, True, False
        self.latest_raw = t_ms
        self.latest_abs = 0
        return 0, False, True


@dataclass
class Stamped:
    ev: Event
    b1: int
    b60: int
    b3600: int


@dataclass
class Mark:
    cond: int
    b1: int
    b60: int
    b3600: int


@dataclass
class NewSlot:
    dir_hash: int
    name_hash: int
    stem_hash: int
    key: tuple[int, int]
    conds: tuple[bool, bool, bool]
    t_abs: int
    paired: bool = False


@dataclass
class DelSlot:
    dir_hash: int
    name_hash: int
    t_abs: int
    paired: bool = False


@dataclass
class CdNew:
    dir_hash: int
    stem_hash: int
    t_abs: int
    paired: bool = False


@dataclass
class CdDel:
    dir_hash: int
    name_hash: int
    t_abs: int
    paired: bool = False


class BadState:
    def __init__(self) -> None:
        self.new_slots: list[Optional[NewSlot]] = [None] * 64
        self.del_slots: list[Optional[DelSlot]] = [None] * 64
        self.new_head = 0
        self.del_head = 0
        self.dedup: list[list[Optional[tuple[int, int]]]] = [
            [None] * 64 for _ in range(3)
        ]
        self.dedup_head = [0, 0, 0]

    @staticmethod
    def _newest(head: int) -> Iterator[int]:
        for step in range(1, 65):
            yield (head - step) % 64


class CdState:
    def __init__(self) -> None:
        self.new_slots: list[Optional[CdNew]] = [None] * 64
        self.del_slots: list[Optional[CdDel]] = [None] * 64
        self.new_head = 0
        self.del_head = 0
        self.marks: list[int] = []


@dataclass
class NoteSlot:
    name_hash: int = -1
    bits: int = 0
    last_abs: int = 0


class NoteDirs:
    def __init__(self) -> None:
        self.slots = [NoteSlot() for _ in range(4)]

    def expire(self, now_abs: int) -> None:
        for slot in self.slots:
            if slot.name_hash != -1 and now_abs - slot.last_abs >= 600000:
                slot.name_hash = -1
                slot.bits = 0
                slot.last_abs = 0

    def add(self, name_hash: int, dir_hash: int, t_abs: int, now_abs: int) -> None:
        self.expire(now_abs)
        bit = 1 << (dir_hash % 64)
        for slot in self.slots:
            if slot.name_hash == name_hash:
                slot.bits |= bit
                if t_abs > slot.last_abs:
                    slot.last_abs = t_abs
                return
        for slot in self.slots:
            if slot.name_hash == -1:
                slot.name_hash = name_hash
                slot.bits = bit
                slot.last_abs = t_abs
                return
        oldest = min(range(4), key=lambda i: (self.slots[i].last_abs, i))
        slot = self.slots[oldest]
        slot.name_hash = name_hash
        slot.bits = bit
        slot.last_abs = t_abs

    def max_bits(self, now_abs: int) -> int:
        self.expire(now_abs)
        best = 0
        for slot in self.slots:
            if slot.name_hash != -1:
                best = max(best, _popcount(slot.bits))
        return best


def _popcount(value: int) -> int:
    return bin(value).count("1")


def _in_window(bucket: int, current: int, count: int) -> bool:
    return current - count + 1 <= bucket <= current


def _clamp(value: int, low: int, high: int) -> int:
    if value < low:
        return low
    if value > high:
        return high
    return value


def _cond_hient(ev: Event) -> bool:
    if not (ev.flags & F_SAMPLED) or not (ev.flags & F_LOWENT):
        return False
    if ev.ent_max < 1664:
        return False
    if rg_event_class_ext(ev) == BMP_EXT_ID and ev.ent_max < 1920:
        return False
    return True


def _file_key(ev: Event) -> tuple[int, int]:
    if (ev.flags & F_DOUBLE_EXT) or ev.ext_id == 0:
        return ev.dir_hash, ev.stem_hash
    return ev.dir_hash, ev.name_hash


class Ref:
    def __init__(self) -> None:
        self.clock = Clock()
        self.events: list[Stamped] = []
        self.marks: list[Mark] = []
        self.bad = BadState()
        self.cd = CdState()
        self.notes = NoteDirs()
        self.last_ack: Optional[int] = None
        self.last_reset = False
        self.ctx_wr_kbps = 0
        self.ctx_age_s = 86400
        self.ctx_loc = 0
        self.ctx_src_caps = 0
        self.ctx_elevated = 0

    def _clear_dynamic(self) -> None:
        self.events.clear()
        self.marks.clear()
        self.bad = BadState()
        self.cd = CdState()
        self.notes = NoteDirs()
        self.last_ack = None

    def set_ctx(self, wr_kbps: int, age_s: int, loc: int,
                src_caps: int, elevated: int) -> None:
        self.ctx_wr_kbps = int(wr_kbps)
        self.ctx_age_s = int(age_s)
        self.ctx_loc = int(loc)
        self.ctx_src_caps = int(src_caps)
        self.ctx_elevated = int(elevated)

    def push(self, record: Event | bytes | bytearray | memoryview) -> None:
        if isinstance(record, Event):
            ev = record
        else:
            ev = unpack_event(bytes(record))
        t_abs, _, reset = self.clock.advance(ev.t_ms)
        self.last_reset = reset
        if reset:
            self._clear_dynamic()
        self.events.append(Stamped(ev, t_abs // 1000, t_abs // 60000,
                                  t_abs // 3600000))

        if ev.kind == KIND_USER_ACK:
            if self.last_ack is None or t_abs > self.last_ack:
                self.last_ack = t_abs

        flags = ev.flags
        u = not (flags & F_EXCLUDED)
        d = bool(flags & F_DOC)
        pre = bool(flags & F_PREEXIST)

        if (ev.kind == KIND_CREATE and (flags & F_SMALLTEXT) and u
                and ev.aux >= 40):
            self.notes.add(ev.name_hash, ev.dir_hash, t_abs,
                           self.clock.latest_abs)

        if not u:
            return

        if pre and ev.kind in (KIND_MODIFY, KIND_RENAME):
            self._bad_count_old(ev, t_abs)
        elif ev.kind == KIND_CREATE or (ev.kind == KIND_RENAME and not pre):
            self._bad_add_new(ev, t_abs)
        elif ev.kind == KIND_MODIFY:
            self._bad_update_modify(ev)

        if ev.kind == KIND_DELETE and d:
            self._bad_add_delete(ev, t_abs)

        if ev.kind == KIND_CREATE or (ev.kind == KIND_RENAME and not pre):
            if ev.ext_id == 0 or (flags & F_DOUBLE_EXT):
                self._cd_add_new(ev, t_abs)
        if ev.kind == KIND_DELETE and d:
            self._cd_add_delete(ev, t_abs)

    def _bad_conds(self, ev: Event) -> tuple[bool, bool, bool]:
        return (bool(ev.flags & F_MAGIC_BAD), _cond_hient(ev),
                bool(ev.flags & F_TAIL_BAD))

    def _bad_count_one(self, cond: int, key: tuple[int, int], t_abs: int) -> None:
        ring = self.bad.dedup[cond]
        if key in ring:
            return
        head = self.bad.dedup_head[cond]
        ring[head] = key
        self.bad.dedup_head[cond] = (head + 1) % 64
        self.marks.append(Mark(cond, t_abs // 1000, t_abs // 60000,
                               t_abs // 3600000))

    def _bad_count_conds(self, conds: tuple[bool, bool, bool],
                         key: tuple[int, int], t_abs: int) -> None:
        for cond in range(3):
            if conds[cond]:
                self._bad_count_one(cond, key, t_abs)

    def _bad_count_old(self, ev: Event, t_abs: int) -> None:
        self._bad_count_conds(self._bad_conds(ev), _file_key(ev), t_abs)

    def _bad_add_new(self, ev: Event, t_abs: int) -> None:
        slot = NewSlot(ev.dir_hash, ev.name_hash, ev.stem_hash,
                       _file_key(ev), self._bad_conds(ev), t_abs)
        idx = self.bad.new_head
        self.bad.new_slots[idx] = slot
        self.bad.new_head = (idx + 1) % 64
        for pos in BadState._newest(self.bad.del_head):
            other = self.bad.del_slots[pos]
            if other is None or other.paired:
                continue
            if other.dir_hash != ev.dir_hash:
                continue
            if other.name_hash != ev.stem_hash and other.name_hash != ev.name_hash:
                continue
            if abs(other.t_abs - t_abs) > 60000:
                continue
            other.paired = True
            slot.paired = True
            self._bad_count_conds(slot.conds, slot.key, t_abs)
            break

    def _bad_add_delete(self, ev: Event, t_abs: int) -> None:
        slot = DelSlot(ev.dir_hash, ev.name_hash, t_abs)
        idx = self.bad.del_head
        self.bad.del_slots[idx] = slot
        self.bad.del_head = (idx + 1) % 64
        for pos in BadState._newest(self.bad.new_head):
            other = self.bad.new_slots[pos]
            if other is None or other.paired:
                continue
            if other.dir_hash != ev.dir_hash:
                continue
            if ev.name_hash != other.stem_hash and ev.name_hash != other.name_hash:
                continue
            if abs(other.t_abs - t_abs) > 60000:
                continue
            other.paired = True
            slot.paired = True
            self._bad_count_conds(other.conds, other.key, t_abs)
            break

    def _bad_update_modify(self, ev: Event) -> None:
        conds = self._bad_conds(ev)
        for pos in BadState._newest(self.bad.new_head):
            other = self.bad.new_slots[pos]
            if other is None:
                continue
            if other.dir_hash == ev.dir_hash and other.name_hash == ev.name_hash:
                other.conds = conds
                return

    def _cd_add_new(self, ev: Event, t_abs: int) -> None:
        slot = CdNew(ev.dir_hash, ev.stem_hash, t_abs)
        idx = self.cd.new_head
        self.cd.new_slots[idx] = slot
        self.cd.new_head = (idx + 1) % 64
        for pos in BadState._newest(self.cd.del_head):
            other = self.cd.del_slots[pos]
            if other is None or other.paired:
                continue
            if other.dir_hash != ev.dir_hash or other.name_hash != ev.stem_hash:
                continue
            if abs(other.t_abs - t_abs) > 60000:
                continue
            other.paired = True
            slot.paired = True
            self.cd.marks.append(t_abs // 1000)
            return

    def _cd_add_delete(self, ev: Event, t_abs: int) -> None:
        slot = CdDel(ev.dir_hash, ev.name_hash, t_abs)
        idx = self.cd.del_head
        self.cd.del_slots[idx] = slot
        self.cd.del_head = (idx + 1) % 64
        for pos in BadState._newest(self.cd.new_head):
            other = self.cd.new_slots[pos]
            if other is None or other.paired:
                continue
            if other.dir_hash != ev.dir_hash or other.stem_hash != ev.name_hash:
                continue
            if abs(other.t_abs - t_abs) > 60000:
                continue
            other.paired = True
            slot.paired = True
            self.cd.marks.append(t_abs // 1000)
            return

    def vector(self, now_ms: int) -> list[int]:
        _, _, reset = self.clock.advance(now_ms)
        self.last_reset = reset
        if reset:
            self._clear_dynamic()
        now_abs = self.clock.latest_abs
        cur1 = now_abs // 1000
        cur60 = now_abs // 60000
        cur3600 = now_abs // 3600000

        mod_doc_10 = 0
        mod_doc_60 = 0
        create_60 = 0
        delete_60 = 0
        rename_60 = 0
        dirs_bits = 0
        exts_bits = 0
        overflow_60 = 0
        sampled_60 = 0
        preexist_60 = 0
        preexist_den = 0
        ent_sum = 0
        ent_count = 0
        dblext_60 = 0
        newext_bins = [0] * 16
        ren_doc2unk_60 = 0
        canary_hit_600 = 0
        canary_del_600 = 0
        note_max_60 = 0
        inhibit_600 = 0
        proc_new_60 = 0
        script_host_60 = 0
        llm_ind_600 = 0
        mod_kb_60 = 0
        tamper_600 = 0

        for stamped in self.events:
            ev = stamped.ev
            flags = ev.flags
            kind = ev.kind
            u = not (flags & F_EXCLUDED)
            d = bool(flags & F_DOC)

            if _in_window(stamped.b60, cur60, 10):
                if flags & F_CANARY:
                    if kind == KIND_DELETE:
                        canary_del_600 += 1
                    if ((kind == KIND_MODIFY and (flags & F_CANARY_BAD))
                            or kind == KIND_RENAME):
                        canary_hit_600 += 1
                if kind == KIND_CMD_INHIBIT:
                    inhibit_600 += 1
                if kind == KIND_NET_LLM or (kind == KIND_PROC_START
                                            and (ev.aux & 0x200)):
                    llm_ind_600 += 1
                if kind == KIND_SELF_TAMPER:
                    tamper_600 += 1

            if not _in_window(stamped.b1, cur1, 60):
                continue

            if kind == KIND_OVERFLOW:
                overflow_60 += 1
            if kind == KIND_PROC_START:
                proc_new_60 += 1
                if ev.aux & 0x100:
                    script_host_60 += 1

            if u:
                if kind == KIND_CREATE:
                    create_60 += 1
                elif kind == KIND_DELETE:
                    delete_60 += 1
                elif kind == KIND_RENAME:
                    rename_60 += 1
                if flags & F_SAMPLED:
                    sampled_60 += 1
                    ent_sum += ev.ent_head
                    ent_count += 1
                if kind in (KIND_CREATE, KIND_RENAME) and (flags & F_DOUBLE_EXT):
                    dblext_60 += 1
                if kind in (KIND_CREATE, KIND_RENAME) and ev.ext_id == 0 \
                        and ev.ext_hash != 0:
                    newext_bins[ev.ext_hash % 16] += 1
                if kind == KIND_RENAME and d and ev.ext_id == 0:
                    ren_doc2unk_60 += 1
                if kind in (KIND_CREATE, KIND_MODIFY) \
                        and (flags & F_SMALLTEXT):
                    note_max_60 = max(note_max_60, ev.aux)

            if d and u:
                if kind == KIND_MODIFY:
                    mod_doc_60 += 1
                    mod_kb_60 += ev.size // 1024
                    if _in_window(stamped.b1, cur1, 10):
                        mod_doc_10 += 1
                if kind in (KIND_MODIFY, KIND_DELETE, KIND_RENAME):
                    dirs_bits |= 1 << (ev.dir_hash % 64)
                    preexist_den += 1
                    if flags & F_PREEXIST:
                        preexist_60 += 1
                if kind in (KIND_MODIFY, KIND_DELETE):
                    exts_bits |= 1 << (rg_event_class_ext(ev) % 32)

        mm_10 = mm_60 = mm_600 = mm_d24 = 0
        hient_60 = hient_d24 = tail_60 = 0
        for mark in self.marks:
            if mark.cond == 0:
                if _in_window(mark.b1, cur1, 10):
                    mm_10 += 1
                if _in_window(mark.b1, cur1, 60):
                    mm_60 += 1
                if _in_window(mark.b60, cur60, 10):
                    mm_600 += 1
                if _in_window(mark.b3600, cur3600, 24):
                    mm_d24 += 1
            elif mark.cond == 1:
                if _in_window(mark.b1, cur1, 60):
                    hient_60 += 1
                if _in_window(mark.b3600, cur3600, 24):
                    hient_d24 += 1
            else:
                if _in_window(mark.b1, cur1, 60):
                    tail_60 += 1

        cdpair_60 = sum(1 for bucket in self.cd.marks
                        if _in_window(bucket, cur1, 60))

        out = [0] * RG_NFEAT
        out[0] = min(mod_doc_10, 65535)
        out[1] = min(mod_doc_60, 65535)
        out[2] = min(create_60, 65535)
        out[3] = min(delete_60, 65535)
        out[4] = min(rename_60, 65535)
        out[5] = min(_popcount(dirs_bits), 64)
        out[6] = min(_popcount(exts_bits), 32)
        out[7] = min(overflow_60, 65535)
        out[8] = min(mm_10, 65535)
        out[9] = min(mm_60, 65535)
        out[10] = min(mm_600, 65535)
        out[11] = min(mm_d24, 65535)
        out[12] = min(hient_60, 65535)
        out[13] = min(sampled_60, 65535)
        out[14] = min(1000 * mm_60 // max(1, sampled_60), 1000)
        out[15] = min(preexist_60, 65535)
        out[16] = min(1000 * preexist_60 // max(1, preexist_den), 1000)
        out[17] = min(ent_sum // ent_count if ent_count else 0, 2048)
        out[18] = min(tail_60, 65535)
        out[19] = min(dblext_60, 65535)
        out[20] = min(max(newext_bins), 65535)
        out[21] = min(ren_doc2unk_60, 65535)
        out[22] = min(cdpair_60, 65535)
        out[23] = min(canary_hit_600, 65535)
        out[24] = min(canary_del_600, 65535)
        out[25] = min(note_max_60, 100)
        out[26] = min(self.notes.max_bits(now_abs), 64)
        out[27] = min(inhibit_600, 65535)
        out[28] = min(proc_new_60, 65535)
        out[29] = min(script_host_60, 65535)
        out[30] = min(llm_ind_600, 65535)
        out[31] = _clamp(self.ctx_wr_kbps, 0, 1000000)
        out[32] = _clamp(self.ctx_age_s, 0, 86400)
        out[33] = _clamp(self.ctx_loc, 0, 6)
        out[34] = min(mod_kb_60, 2147483647)
        if self.last_ack is None:
            out[35] = 86400
        else:
            out[35] = _clamp((now_abs - self.last_ack) // 1000, 0, 86400)
        out[36] = _clamp(self.ctx_src_caps, 0, 127)
        out[37] = _clamp(self.ctx_elevated, 0, 1)
        out[38] = min(tamper_600, 65535)
        out[39] = min(hient_d24, 65535)
        return out


def score_families(feat: Sequence[int], have_model: int,
                   model_q16: int) -> list[int]:
    mm_60 = feat[9]
    f1 = 0
    if mm_60 >= 8:
        f1 = max(f1, 50)
    elif mm_60 >= 3:
        f1 = max(f1, 35)
    elif mm_60 >= 1:
        f1 = max(f1, 15)
    if feat[10] >= 5:
        f1 = max(f1, 40)
    if feat[11] >= 10:
        f1 = max(f1, 60)
    elif feat[11] >= 3:
        f1 = max(f1, 30)
    if feat[12] >= 8:
        f1 = max(f1, 45)
    elif feat[12] >= 3:
        f1 = max(f1, 30)
    if feat[39] >= 10:
        f1 = max(f1, 60)
    elif feat[39] >= 3:
        f1 = max(f1, 30)
    if feat[18] >= 5:
        f1 = max(f1, 25)

    f2 = 55 if feat[23] >= 2 else 45 if feat[23] >= 1 else 0
    if feat[24] >= 1:
        f2 += 10
    f2 = min(f2, 55)

    note_hi = feat[25] >= 70
    dirs_hi = feat[26] >= 3
    if note_hi and dirs_hi:
        f3 = 50
    elif note_hi:
        f3 = 30
    elif dirs_hi:
        f3 = 25
    else:
        f3 = 0

    f4 = 0
    if feat[19] >= 20:
        f4 = max(f4, 40)
    elif feat[19] >= 5:
        f4 = max(f4, 25)
    if feat[20] >= 20:
        f4 = max(f4, 40)
    elif feat[20] >= 5:
        f4 = max(f4, 25)
    if feat[21] >= 5:
        f4 = max(f4, 30)
    if feat[22] >= 5:
        f4 = max(f4, 30)

    f5 = 40 if feat[27] >= 1 else 0

    f6 = 0
    if feat[1] >= 30 and feat[5] >= 3 and feat[16] >= 500:
        f6 = max(f6, 20)
    if feat[7] >= 1 and feat[15] >= 10:
        f6 = max(f6, 10)
    if feat[35] < 1800:
        f6 = 0

    f7 = 0
    if feat[33] in (4, 5, 6) and feat[32] < 600 and feat[31] >= 256:
        f7 = max(f7, 15)
    if feat[29] >= 1 and feat[1] >= 30:
        f7 = max(f7, 10)

    f8 = 5 if feat[30] >= 1 else 0

    f9 = 0
    if have_model and feat[35] >= 1800:
        if model_q16 >= 192967:
            f9 = 30
        elif model_q16 >= 90852:
            f9 = 20
        elif model_q16 >= 0:
            f9 = 10

    return [f1, f2, f3, f4, f5, f6, f7, f8, f9]


def raw_level(feat: Sequence[int], fam: Sequence[int]) -> int:
    total = sum(fam)
    strong = sum(1 for i in range(5) if fam[i] >= 25)
    if total >= 100 and strong >= 2:
        return 3
    if total >= 60 and strong >= 1:
        return 2
    if total >= 25 or feat[38] >= 1:
        return 1
    return 0


@dataclass
class Verdict:
    fam: list[int]
    total: int
    strong: int
    level: int

    def __iter__(self) -> Iterator[Any]:
        # 넷으로 풀어 쓰는 편의를 위한 것이다.
        yield self.fam
        yield self.total
        yield self.strong
        yield self.level

    def __getitem__(self, key: int | str) -> int | list[int]:
        if isinstance(key, str):
            if key == "fam":
                return self.fam
            if key == "total":
                return self.total
            if key == "strong":
                return self.strong
            if key == "level":
                return self.level
            raise KeyError(key)
        return (self.fam, self.total, self.strong, self.level)[key]


class Score:
    def __init__(self) -> None:
        self.clear()

    def clear(self) -> None:
        self.last_now: Optional[int] = None
        self.clock_ms = 0
        self.history: list[tuple[int, int]] = []
        self.latch3 = False

    def step(self, now_ms: int, feat: Sequence[int], have_model: int,
             model_q16: int) -> Verdict:
        fam = score_families(feat, have_model, model_q16)
        total = sum(fam)
        strong = sum(1 for i in range(5) if fam[i] >= 25)
        raw = raw_level(feat, fam)

        now = now_ms & 0xFFFFFFFF
        if self.last_now is None:
            self.clock_ms = 0
        else:
            self.clock_ms += (now - self.last_now) & 0xFFFFFFFF
        self.last_now = now
        if raw == 3:
            self.latch3 = True
        self.history.append((self.clock_ms, raw))
        cutoff = self.clock_ms - 600000
        while self.history and self.history[0][0] < cutoff:
            self.history.pop(0)
        level = 3 if self.latch3 else max(item[1] for item in self.history)
        return Verdict(fam, total, strong, level)


def trace(path: str | Path, every_ms: int = 250) -> None:
    events = read_rgl(path)
    if not events:
        return
    ref = Ref()
    score = Score()
    last_emit: Optional[int] = None
    for index, ev in enumerate(events):
        ref.push(ev)
        due = (last_emit is None or ref.last_reset
               or ref.clock.latest_abs - last_emit >= every_ms
               or index == len(events) - 1)
        if not due:
            continue
        now = ref.clock.latest_raw
        feat = ref.vector(now)
        verdict = score.step(now, feat, 0, 0)
        fam_text = " ".join(str(value) for value in verdict.fam)
        feat_text = " ".join(str(value) for value in feat)
        print(f"{now} {verdict.level} {verdict.total} {verdict.strong} "
              f"{fam_text} | {feat_text}")
        last_emit = ref.clock.latest_abs


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="RGF1 기준 모형")
    sub = parser.add_subparsers(dest="command", required=True)
    trace_parser = sub.add_parser("trace", help=".rgl 을 재생한다")
    trace_parser.add_argument("file", help=".rgl 파일")
    trace_parser.add_argument("--every-ms", type=int, default=250)
    args = parser.parse_args(argv)
    if args.command == "trace":
        if args.every_ms < 0:
            parser.error("--every-ms 는 음수가 될 수 없다")
        trace(args.file, args.every_ms)
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())