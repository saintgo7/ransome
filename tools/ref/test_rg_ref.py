from __future__ import annotations

import subprocess
import sys
from pathlib import Path

if __package__:
    from .rg_ref import (
        Event, Ref, Score, Verdict, class_ext_id, double_ext, fnv1a,
        fnv1a_path, path_hashes, read_rgl, rg_event_class_ext, unpack_event,
        write_rgl, F_CANARY, F_CANARY_BAD, F_DOC, F_DOUBLE_EXT, F_EXCLUDED,
        F_LOWENT, F_MAGIC_BAD, F_PREEXIST, F_SAMPLED, F_SMALLTEXT,
        F_TAIL_BAD, KIND_CMD_INHIBIT, KIND_CREATE, KIND_DELETE, KIND_MODIFY,
        KIND_NET_LLM, KIND_OVERFLOW, KIND_PROC_START, KIND_RENAME,
        KIND_SELF_TAMPER, KIND_TICK, KIND_USER_ACK,
    )
else:
    from rg_ref import (
        Event, Ref, Score, Verdict, class_ext_id, double_ext, fnv1a,
        fnv1a_path, path_hashes, read_rgl, rg_event_class_ext, unpack_event,
        write_rgl, F_CANARY, F_CANARY_BAD, F_DOC, F_DOUBLE_EXT, F_EXCLUDED,
        F_LOWENT, F_MAGIC_BAD, F_PREEXIST, F_SAMPLED, F_SMALLTEXT,
        F_TAIL_BAD, KIND_CMD_INHIBIT, KIND_CREATE, KIND_DELETE, KIND_MODIFY,
        KIND_NET_LLM, KIND_OVERFLOW, KIND_PROC_START, KIND_RENAME,
        KIND_SELF_TAMPER, KIND_TICK, KIND_USER_ACK,
    )

BASE = 1000000


def E(kind: int, t: int = BASE, flags: int = 0, dir_hash: int = 1,
      name_hash: int = 2, stem_hash: int = 3, ext_hash: int = 0,
      ext_id: int = 0, ext2_id: int = 0, size: int = 0,
      ent_head: int = 0xFFFF, ent_max: int = 0xFFFF, aux: int = 0,
      src: int = 1, pid: int = 0, seq: int = 0) -> Event:
    return Event(
        t_ms=t, kind=kind, src=src, flags=flags, dir_hash=dir_hash,
        name_hash=name_hash, stem_hash=stem_hash, ext_hash=ext_hash,
        ext_id=ext_id, ext2_id=ext2_id, size=size, ent_head=ent_head,
        ent_max=ent_max, pid=pid, aux=aux, seq=seq,
    )


def feat_with(**values: int) -> list[int]:
    feat = [0] * 40
    feat[35] = 86400
    for key, value in values.items():
        assert key.startswith("f")
        feat[int(key[1:])] = value
    return feat


# ---------- C1: 기록, 해시, 확장자 ----------

def test_event_record_roundtrip() -> None:
    ev = E(KIND_RENAME, t=0x12345678, flags=0x1FFF, dir_hash=0xDEADBEEF,
           name_hash=0x11111111, stem_hash=0x22222222, ext_hash=0x33333333,
           ext_id=2, ext2_id=7, size=0xFFFFFFFF, ent_head=2048,
           ent_max=1664, pid=0xCAFEBABE, aux=100, seq=65535)
    raw = ev.pack()
    assert len(raw) == 48
    assert unpack_event(raw) == ev
    assert unpack_event(raw).rsv == 0


def test_rgl_roundtrip(tmp_path: Path) -> None:
    events = [E(KIND_TICK, t=1), E(KIND_CREATE, t=2, name_hash=9)]
    path = tmp_path / "a.rgl"
    write_rgl(path, events)
    raw = path.read_bytes()
    assert raw[:4] == b"RGL1"
    assert len(raw) == 16 + 48 * 2
    assert read_rgl(path) == events


def test_rgl_rejects_bad_header(tmp_path: Path) -> None:
    path = tmp_path / "bad.rgl"
    path.write_bytes(b"NOPE" + b"\0" * 20)
    try:
        read_rgl(path)
    except ValueError:
        pass
    else:
        raise AssertionError("잘못된 rgl 머리를 받아들였다")


def test_fnv_reference_values() -> None:
    assert fnv1a(b"a") == 0xE40C292C
    assert fnv1a(b"foobar") == 0xBF9CF968
    assert path_hashes("a")[1] == 0xE40C292C
    assert path_hashes("foobar")[1] == 0xBF9CF968


def test_path_hashes_and_normalization() -> None:
    parent, name, stem, ext = path_hashes("C:/Users/A/Report.DOCX")
    assert parent == fnv1a_path("C:\\Users\\A")
    assert name == fnv1a("report.docx".encode())
    assert stem == fnv1a(b"report")
    assert ext == fnv1a(b"docx")
    assert path_hashes("a.docx.locked")[2] == fnv1a(b"a.docx")
    assert path_hashes("a.docx.locked")[3] == fnv1a(b"locked")
    assert path_hashes(".hidden")[3] == 0
    assert path_hashes(".hidden")[2] == fnv1a(b".hidden")
    assert path_hashes("a.")[3] == 0
    assert path_hashes("폴더/📁 문서.txt")[1] == fnv1a(
        "📁 문서.txt".encode("utf-8"))


def test_class_ext() -> None:
    assert class_ext_id(KIND_RENAME, 5, 2) == 2
    assert class_ext_id(KIND_MODIFY, 5, 2) == 5
    assert class_ext_id(KIND_MODIFY, 0, 2) == 2
    assert class_ext_id(KIND_CREATE, 0, 0) == 0
    ev = E(KIND_RENAME, ext_id=5, ext2_id=2)
    assert rg_event_class_ext(ev) == 2


def test_double_ext() -> None:
    assert double_ext("report.hwp.locked")
    assert double_ext("a.docx.enc")
    assert not double_ext("a.docx.bak")
    assert not double_ext("archive.tar.gz")
    assert not double_ext("report.hwp")
    assert not double_ext("a.docx.toolongextension123")


# ---------- C2: 시간 ----------

def test_late_event_goes_to_past_bucket_without_rewind() -> None:
    ref = Ref()
    ref.push(E(KIND_MODIFY, t=10000, flags=F_DOC))
    assert ref.vector(10000)[1] == 1
    ref.push(E(KIND_MODIFY, t=7000, flags=F_DOC))
    assert ref.vector(10000)[1] == 2
    assert ref.vector(11000)[1] == 2


def test_too_old_event_resets_everything() -> None:
    ref = Ref()
    ref.push(E(KIND_MODIFY, t=10000, flags=F_DOC))
    ref.push(E(KIND_MODIFY, t=3999, flags=F_DOC))
    out = ref.vector(3999)
    assert out[1] == 1


def test_wrap_keeps_window() -> None:
    ref = Ref()
    ref.push(E(KIND_MODIFY, t=0xFFFFFF00, flags=F_DOC))
    ref.push(E(KIND_MODIFY, t=0x00000100, flags=F_DOC))
    assert ref.vector(0x00000100)[1] == 2


def test_forward_gap_clears_w60_but_not_d24() -> None:
    ref = Ref()
    ref.push(E(KIND_MODIFY, t=BASE,
               flags=F_DOC | F_PREEXIST | F_MAGIC_BAD))
    ref.push(E(KIND_MODIFY, t=BASE + 60000, flags=F_DOC))
    out = ref.vector(BASE + 60000)
    assert out[1] == 1
    assert out[9] == 0
    assert out[15] == 0
    assert out[11] == 1


def test_forward_2p31_resets() -> None:
    ref = Ref()
    ref.push(E(KIND_MODIFY, t=1000, flags=F_DOC))
    ref.push(E(KIND_MODIFY, t=(1000 + 0x80000000) & 0xFFFFFFFF, flags=F_DOC))
    assert ref.vector((1000 + 0x80000000) & 0xFFFFFFFF)[1] == 1


def test_vector_late_time_uses_latest() -> None:
    ref = Ref()
    ref.push(E(KIND_MODIFY, t=10000, flags=F_DOC))
    assert ref.vector(12000) == ref.vector(11000)


# ---------- C2: 기본 창 특징 ----------

def test_mod_doc_windows_and_filters() -> None:
    ref = Ref()
    ref.push(E(KIND_MODIFY, t=BASE, flags=F_DOC))
    ref.push(E(KIND_MODIFY, t=BASE + 1000, flags=F_DOC))
    ref.push(E(KIND_MODIFY, t=BASE + 1000, flags=F_DOC | F_EXCLUDED))
    ref.push(E(KIND_MODIFY, t=BASE + 1000, flags=0))
    ref.push(E(KIND_CREATE, t=BASE + 1000, flags=F_DOC))
    assert ref.vector(BASE + 9000)[0] == 2
    assert ref.vector(BASE + 9000)[1] == 2
    assert ref.vector(BASE + 11000)[0] == 0
    assert ref.vector(BASE + 11000)[1] == 2


def test_create_delete_rename_counts() -> None:
    ref = Ref()
    ref.push(E(KIND_CREATE, t=BASE))
    ref.push(E(KIND_CREATE, t=BASE, flags=F_EXCLUDED))
    ref.push(E(KIND_DELETE, t=BASE))
    ref.push(E(KIND_RENAME, t=BASE))
    out = ref.vector(BASE)
    assert out[2] == 1
    assert out[3] == 1
    assert out[4] == 1


def test_dirs_bitmap_or_and_mod64() -> None:
    ref = Ref()
    for dir_hash in (1, 2, 3, 65):
        ref.push(E(KIND_MODIFY, t=BASE, flags=F_DOC, dir_hash=dir_hash))
    ref.push(E(KIND_CREATE, t=BASE, flags=F_DOC, dir_hash=9))
    assert ref.vector(BASE)[5] == 3


def test_exts_bitmap_uses_class_ext() -> None:
    ref = Ref()
    ref.push(E(KIND_MODIFY, t=BASE, flags=F_DOC, ext_id=2))
    ref.push(E(KIND_DELETE, t=BASE, flags=F_DOC, ext_id=3))
    ref.push(E(KIND_MODIFY, t=BASE, flags=F_DOC, ext_id=2))
    ref.push(E(KIND_RENAME, t=BASE, flags=F_DOC, ext_id=0, ext2_id=7))
    ref.push(E(KIND_MODIFY, t=BASE, flags=F_DOC, ext_id=0, ext2_id=26))
    # 6번은 MODIFY·DELETE 만 센다. 비트 2, 3, 26.
    assert ref.vector(BASE)[6] == 3


def test_overflow_counts_excluded() -> None:
    ref = Ref()
    ref.push(E(KIND_OVERFLOW, t=BASE))
    ref.push(E(KIND_OVERFLOW, t=BASE, flags=F_EXCLUDED))
    assert ref.vector(BASE)[7] == 2


# ---------- C2: BAD 규칙 ----------

def test_bad_old_file_immediate() -> None:
    ref = Ref()
    ref.push(E(KIND_MODIFY, t=BASE, flags=F_DOC | F_PREEXIST | F_MAGIC_BAD,
               name_hash=10, stem_hash=11))
    ref.push(E(KIND_RENAME, t=BASE, flags=F_PREEXIST | F_MAGIC_BAD,
               name_hash=20, stem_hash=21))
    ref.push(E(KIND_MODIFY, t=BASE, flags=F_MAGIC_BAD,
               name_hash=30, stem_hash=31))
    out = ref.vector(BASE)
    assert out[8] == 2
    assert out[9] == 2
    assert out[10] == 2
    assert out[11] == 2


def test_bad_create_delete_pair_both_orders() -> None:
    for create_first in (True, False):
        ref = Ref()
        create = E(KIND_CREATE, t=BASE, flags=F_MAGIC_BAD, dir_hash=1,
                   name_hash=100, stem_hash=200, ext_id=0)
        delete = E(KIND_DELETE, t=BASE + 1000, flags=F_DOC | F_PREEXIST,
                   dir_hash=1, name_hash=200)
        if create_first:
            ref.push(create)
            ref.push(delete)
        else:
            delete.t_ms = BASE
            create.t_ms = BASE + 1000
            ref.push(delete)
            ref.push(create)
        out = ref.vector(BASE + 1000)
        assert out[9] == 1
        assert out[22] == 1


def test_bad_pair_matches_name_too_but_cdpair_does_not() -> None:
    ref = Ref()
    ref.push(E(KIND_CREATE, t=BASE, flags=F_MAGIC_BAD, dir_hash=1,
               name_hash=100, stem_hash=200, ext_id=0))
    ref.push(E(KIND_DELETE, t=BASE + 100, flags=F_DOC, dir_hash=1,
               name_hash=100))
    out = ref.vector(BASE + 100)
    assert out[9] == 1
    assert out[22] == 0


def test_bad_pair_requires_60s_and_d_u_delete() -> None:
    ref = Ref()
    ref.push(E(KIND_CREATE, t=BASE, flags=F_MAGIC_BAD, dir_hash=1,
               name_hash=100, stem_hash=200, ext_id=0))
    ref.push(E(KIND_DELETE, t=BASE + 60001, flags=F_DOC, dir_hash=1,
               name_hash=200))
    assert ref.vector(BASE + 60001)[9] == 0

    ref = Ref()
    ref.push(E(KIND_CREATE, t=BASE, flags=F_MAGIC_BAD, dir_hash=1,
               name_hash=100, stem_hash=200, ext_id=0))
    ref.push(E(KIND_DELETE, t=BASE + 1000, flags=F_DOC | F_EXCLUDED,
               dir_hash=1, name_hash=200))
    assert ref.vector(BASE + 1000)[9] == 0


def test_bad_modify_updates_new_slot() -> None:
    ref = Ref()
    ref.push(E(KIND_CREATE, t=BASE, flags=0, dir_hash=1, name_hash=100,
               stem_hash=200, ext_id=0))
    ref.push(E(KIND_MODIFY, t=BASE + 100, flags=F_MAGIC_BAD, dir_hash=1,
               name_hash=100))
    ref.push(E(KIND_DELETE, t=BASE + 200, flags=F_DOC, dir_hash=1,
               name_hash=200))
    assert ref.vector(BASE + 200)[9] == 1


def test_bad_dedup_per_condition_and_key() -> None:
    ref = Ref()
    flags = F_PREEXIST | F_MAGIC_BAD | F_TAIL_BAD
    ref.push(E(KIND_MODIFY, t=BASE, flags=flags, dir_hash=1,
               name_hash=100, stem_hash=200, ext_id=2))
    ref.push(E(KIND_MODIFY, t=BASE + 100, flags=flags, dir_hash=1,
               name_hash=100, stem_hash=200, ext_id=2))
    ref.push(E(KIND_MODIFY, t=BASE + 200, flags=flags, dir_hash=1,
               name_hash=101, stem_hash=201, ext_id=2))
    out = ref.vector(BASE + 200)
    assert out[9] == 2
    assert out[18] == 2


def test_bad_windows_w600_d24() -> None:
    ref = Ref()
    ref.push(E(KIND_MODIFY, t=BASE, flags=F_PREEXIST | F_MAGIC_BAD))
    assert ref.vector(BASE)[10] == 1
    assert ref.vector(BASE + 600000)[10] == 0
    assert ref.vector(BASE + 600000)[11] == 1
    assert ref.vector(BASE + 24 * 3600000)[11] == 0


# ---------- C2: 엔트로피와 비율 ----------

def test_hient_thresholds_and_bmp() -> None:
    ref = Ref()
    ref.push(E(KIND_MODIFY, t=BASE,
               flags=F_PREEXIST | F_SAMPLED | F_LOWENT, ent_max=1663))
    assert ref.vector(BASE)[12] == 0
    ref = Ref()
    ref.push(E(KIND_MODIFY, t=BASE,
               flags=F_PREEXIST | F_SAMPLED | F_LOWENT, ent_max=1664))
    assert ref.vector(BASE)[12] == 1
    ref = Ref()
    ref.push(E(KIND_MODIFY, t=BASE,
               flags=F_PREEXIST | F_SAMPLED | F_LOWENT, ext_id=26,
               ent_max=1919))
    assert ref.vector(BASE)[12] == 0
    ref = Ref()
    ref.push(E(KIND_MODIFY, t=BASE,
               flags=F_PREEXIST | F_SAMPLED | F_LOWENT, ext_id=26,
               ent_max=1920))
    out = ref.vector(BASE)
    assert out[12] == 1
    assert out[39] == 1
    out = ref.vector(BASE + 24 * 3600000)
    assert out[12] == 0
    assert out[39] == 0


def test_hient_rename_uses_old_ext() -> None:
    ref = Ref()
    ref.push(E(KIND_RENAME, t=BASE,
               flags=F_PREEXIST | F_SAMPLED | F_LOWENT,
               ext_id=0, ext2_id=26, ent_max=1919))
    assert ref.vector(BASE)[12] == 0


def test_sampled_and_mm_permille() -> None:
    ref = Ref()
    ref.push(E(KIND_MODIFY, t=BASE,
               flags=F_PREEXIST | F_MAGIC_BAD | F_SAMPLED,
               name_hash=10, stem_hash=11))
    ref.push(E(KIND_MODIFY, t=BASE,
               flags=F_PREEXIST | F_MAGIC_BAD | F_SAMPLED,
               name_hash=20, stem_hash=21))
    ref.push(E(KIND_CREATE, t=BASE, flags=F_SAMPLED))
    ref.push(E(KIND_CREATE, t=BASE, flags=F_SAMPLED))
    out = ref.vector(BASE)
    assert out[13] == 4
    assert out[9] == 2
    assert out[14] == 500


def test_preexist_and_permille() -> None:
    ref = Ref()
    ref.push(E(KIND_MODIFY, t=BASE, flags=F_DOC | F_PREEXIST))
    ref.push(E(KIND_DELETE, t=BASE, flags=F_DOC))
    ref.push(E(KIND_RENAME, t=BASE, flags=F_DOC))
    ref.push(E(KIND_CREATE, t=BASE, flags=F_DOC | F_PREEXIST))
    out = ref.vector(BASE)
    assert out[15] == 1
    assert out[16] == 333


def test_ent_head_avg() -> None:
    ref = Ref()
    ref.push(E(KIND_CREATE, t=BASE, flags=F_SAMPLED, ent_head=100))
    ref.push(E(KIND_MODIFY, t=BASE, flags=F_SAMPLED, ent_head=201))
    ref.push(E(KIND_CREATE, t=BASE, flags=F_SAMPLED | F_EXCLUDED,
               ent_head=2000))
    assert ref.vector(BASE)[17] == 150
    ref = Ref()
    assert ref.vector(BASE)[17] == 0
    ref = Ref()
    ref.push(E(KIND_CREATE, t=BASE, flags=F_SAMPLED, ent_head=3000))
    assert ref.vector(BASE)[17] == 0  # 2048 을 넘는 값은 잘못된 사건이라 버린다


def test_tail_bad() -> None:
    ref = Ref()
    ref.push(E(KIND_MODIFY, t=BASE, flags=F_PREEXIST | F_TAIL_BAD))
    assert ref.vector(BASE)[18] == 1


# ---------- C2: 이름·미끼·협박문 ----------

def test_dblext_and_newext_top() -> None:
    ref = Ref()
    ref.push(E(KIND_CREATE, t=BASE, flags=F_DOUBLE_EXT))
    ref.push(E(KIND_RENAME, t=BASE, flags=F_DOUBLE_EXT))
    ref.push(E(KIND_MODIFY, t=BASE, flags=F_DOUBLE_EXT))
    ref.push(E(KIND_CREATE, t=BASE, flags=F_DOUBLE_EXT | F_EXCLUDED))
    ref.push(E(KIND_CREATE, t=BASE, ext_id=0, ext_hash=1))
    ref.push(E(KIND_CREATE, t=BASE, ext_id=0, ext_hash=17))
    ref.push(E(KIND_RENAME, t=BASE, ext_id=0, ext_hash=2))
    ref.push(E(KIND_CREATE, t=BASE, ext_id=0, ext_hash=0))
    ref.push(E(KIND_CREATE, t=BASE, ext_id=3, ext_hash=3))
    out = ref.vector(BASE)
    assert out[19] == 2
    assert out[20] == 2


def test_ren_doc2unk() -> None:
    ref = Ref()
    ref.push(E(KIND_RENAME, t=BASE, flags=F_DOC, ext_id=0))
    ref.push(E(KIND_RENAME, t=BASE, flags=F_DOC, ext_id=2))
    ref.push(E(KIND_RENAME, t=BASE, flags=0, ext_id=0))
    ref.push(E(KIND_CREATE, t=BASE, flags=F_DOC, ext_id=0))
    assert ref.vector(BASE)[21] == 1


def test_cdpair_conditions() -> None:
    ref = Ref()
    ref.push(E(KIND_CREATE, t=BASE, dir_hash=1, name_hash=100,
               stem_hash=200, ext_id=5, flags=F_DOUBLE_EXT))
    ref.push(E(KIND_DELETE, t=BASE + 100, flags=F_DOC, dir_hash=1,
               name_hash=200))
    assert ref.vector(BASE + 100)[22] == 1

    ref = Ref()
    ref.push(E(KIND_CREATE, t=BASE, dir_hash=1, name_hash=100,
               stem_hash=200, ext_id=5))
    ref.push(E(KIND_DELETE, t=BASE + 100, flags=F_DOC, dir_hash=1,
               name_hash=200))
    assert ref.vector(BASE + 100)[22] == 0

    ref = Ref()
    ref.push(E(KIND_CREATE, t=BASE, dir_hash=1, name_hash=100,
               stem_hash=200, ext_id=0, flags=F_EXCLUDED))
    ref.push(E(KIND_DELETE, t=BASE + 100, flags=F_DOC, dir_hash=1,
               name_hash=200))
    assert ref.vector(BASE + 100)[22] == 0


def test_canary_features_w600() -> None:
    ref = Ref()
    ref.push(E(KIND_MODIFY, t=BASE, flags=F_CANARY | F_CANARY_BAD))
    ref.push(E(KIND_RENAME, t=BASE, flags=F_CANARY))
    ref.push(E(KIND_MODIFY, t=BASE, flags=F_CANARY))
    ref.push(E(KIND_DELETE, t=BASE, flags=F_CANARY | F_EXCLUDED))
    out = ref.vector(BASE)
    assert out[23] == 2
    assert out[24] == 1
    assert ref.vector(BASE + 600000)[23] == 0
    assert ref.vector(BASE + 600000)[24] == 0


def test_note_max_60() -> None:
    ref = Ref()
    ref.push(E(KIND_CREATE, t=BASE, flags=F_SMALLTEXT, aux=70))
    ref.push(E(KIND_MODIFY, t=BASE, flags=F_SMALLTEXT, aux=85))
    ref.push(E(KIND_CREATE, t=BASE, flags=F_SMALLTEXT | F_EXCLUDED,
               aux=100))
    ref.push(E(KIND_DELETE, t=BASE, flags=F_SMALLTEXT, aux=100))
    assert ref.vector(BASE)[25] == 85
    assert ref.vector(BASE + 61000)[25] == 0


def test_note_dirs_bits_slots_and_expiry() -> None:
    ref = Ref()
    for dir_hash in (1, 2, 65):
        ref.push(E(KIND_CREATE, t=BASE, flags=F_SMALLTEXT, aux=40,
                   name_hash=7, dir_hash=dir_hash))
    ref.push(E(KIND_CREATE, t=BASE, flags=F_SMALLTEXT, aux=39,
               name_hash=8, dir_hash=3))
    ref.push(E(KIND_MODIFY, t=BASE, flags=F_SMALLTEXT, aux=100,
               name_hash=9, dir_hash=4))
    assert ref.vector(BASE)[26] == 2

    ref = Ref()
    for i in range(4):
        ref.push(E(KIND_CREATE, t=BASE, flags=F_SMALLTEXT, aux=50,
                   name_hash=100 + i, dir_hash=i + 1))
    ref.push(E(KIND_CREATE, t=BASE + 1000, flags=F_SMALLTEXT, aux=50,
               name_hash=200, dir_hash=9))
    ref.push(E(KIND_CREATE, t=BASE + 2000, flags=F_SMALLTEXT, aux=50,
               name_hash=200, dir_hash=10))
    assert ref.vector(BASE + 2000)[26] == 2

    ref = Ref()
    ref.push(E(KIND_CREATE, t=BASE, flags=F_SMALLTEXT, aux=50,
               name_hash=1, dir_hash=1))
    assert ref.vector(BASE + 599999)[26] == 1
    assert ref.vector(BASE + 600000)[26] == 0


# ---------- C2: 프로세스·문맥·기타 ----------

def test_inhibit_proc_script_llm_tamper_ignore_excluded() -> None:
    ref = Ref()
    ref.push(E(KIND_CMD_INHIBIT, t=BASE, flags=F_EXCLUDED))
    ref.push(E(KIND_PROC_START, t=BASE, aux=0x100))
    ref.push(E(KIND_PROC_START, t=BASE, aux=0))
    ref.push(E(KIND_PROC_START, t=BASE, aux=0x200))
    ref.push(E(KIND_NET_LLM, t=BASE, flags=F_EXCLUDED))
    ref.push(E(KIND_SELF_TAMPER, t=BASE, flags=F_EXCLUDED))
    out = ref.vector(BASE)
    assert out[27] == 1
    assert out[28] == 3
    assert out[29] == 1
    assert out[30] == 2
    assert out[38] == 1
    assert ref.vector(BASE + 600000)[27] == 0


def test_context_features_and_defaults() -> None:
    ref = Ref()
    out = ref.vector(BASE)
    assert out[31:34] == [0, 86400, 0]
    assert out[36] == 0
    assert out[37] == 0
    ref.set_ctx(300, 100, 5, 127, 1)
    out = ref.vector(BASE)
    assert out[31] == 300
    assert out[32] == 100
    assert out[33] == 5
    assert out[36] == 127
    assert out[37] == 1
    ref.set_ctx(-5, -1, 9, 999, 7)
    out = ref.vector(BASE)
    assert out[31] == 0
    assert out[32] == 0
    assert out[33] == 6
    assert out[36] == 127
    assert out[37] == 1


def test_mod_kb_60_floor_per_event() -> None:
    ref = Ref()
    ref.push(E(KIND_MODIFY, t=BASE, flags=F_DOC, size=2048))
    ref.push(E(KIND_MODIFY, t=BASE, flags=F_DOC, size=1023))
    ref.push(E(KIND_MODIFY, t=BASE, flags=F_DOC, size=1536))
    ref.push(E(KIND_MODIFY, t=BASE, flags=F_DOC | F_EXCLUDED, size=99999))
    ref.push(E(KIND_CREATE, t=BASE, flags=F_DOC, size=99999))
    assert ref.vector(BASE)[34] == 3


def test_ack_age() -> None:
    ref = Ref()
    assert ref.vector(BASE)[35] == 86400
    ref.push(E(KIND_USER_ACK, t=BASE))
    assert ref.vector(BASE + 5000)[35] == 5
    ref.push(E(KIND_USER_ACK, t=BASE + 4000))
    assert ref.vector(BASE + 5000)[35] == 1
    ref.push(E(KIND_USER_ACK, t=BASE + 1000))
    assert ref.vector(BASE + 5000)[35] == 1


# ---------- C2b: 가족 점수 ----------

def test_f1_thresholds() -> None:
    assert Score().step(0, feat_with(f9=1), 0, 0).fam[0] == 15
    assert Score().step(0, feat_with(f9=3), 0, 0).fam[0] == 35
    assert Score().step(0, feat_with(f9=8), 0, 0).fam[0] == 50
    assert Score().step(0, feat_with(f10=5), 0, 0).fam[0] == 40
    assert Score().step(0, feat_with(f11=3), 0, 0).fam[0] == 30
    assert Score().step(0, feat_with(f11=10), 0, 0).fam[0] == 60
    assert Score().step(0, feat_with(f12=3), 0, 0).fam[0] == 30
    assert Score().step(0, feat_with(f12=8), 0, 0).fam[0] == 45
    assert Score().step(0, feat_with(f39=3), 0, 0).fam[0] == 30
    assert Score().step(0, feat_with(f39=10), 0, 0).fam[0] == 60
    assert Score().step(0, feat_with(f18=5), 0, 0).fam[0] == 25
    assert Score().step(0, feat_with(f9=8, f11=10), 0, 0).fam[0] == 60


def test_f2_thresholds() -> None:
    assert Score().step(0, feat_with(f23=1), 0, 0).fam[1] == 45
    assert Score().step(0, feat_with(f23=2), 0, 0).fam[1] == 55
    assert Score().step(0, feat_with(f23=1, f24=1), 0, 0).fam[1] == 55
    assert Score().step(0, feat_with(f24=1), 0, 0).fam[1] == 10


def test_f3_thresholds() -> None:
    assert Score().step(0, feat_with(f25=70, f26=3), 0, 0).fam[2] == 50
    assert Score().step(0, feat_with(f25=70, f26=2), 0, 0).fam[2] == 30
    assert Score().step(0, feat_with(f25=69, f26=3), 0, 0).fam[2] == 25
    assert Score().step(0, feat_with(f25=69, f26=2), 0, 0).fam[2] == 0


def test_f4_thresholds() -> None:
    # 낯선 확장자는 헌 문서가 함께 바뀔 때(preexist_60=f15≥5)만 센다(e191a86, C2b-score.md F4)
    assert Score().step(0, feat_with(f15=5, f19=5), 0, 0).fam[3] == 25
    assert Score().step(0, feat_with(f15=5, f19=20), 0, 0).fam[3] == 40
    assert Score().step(0, feat_with(f15=5, f20=5), 0, 0).fam[3] == 25
    assert Score().step(0, feat_with(f15=5, f20=20), 0, 0).fam[3] == 40
    assert Score().step(0, feat_with(f15=4, f19=20, f20=20), 0, 0).fam[3] == 0
    assert Score().step(0, feat_with(f21=5), 0, 0).fam[3] == 30
    assert Score().step(0, feat_with(f22=5), 0, 0).fam[3] == 30


def test_f5_f6_f7_f8_thresholds() -> None:
    assert Score().step(0, feat_with(f27=1), 0, 0).fam[4] == 40
    assert Score().step(0, feat_with(f1=30, f5=3, f16=500), 0, 0).fam[5] == 20
    assert Score().step(0, feat_with(f7=1, f15=10), 0, 0).fam[5] == 10
    assert Score().step(0, feat_with(f1=30, f5=3, f16=500, f7=1,
                                    f15=10), 0, 0).fam[5] == 20
    assert Score().step(0, feat_with(f1=30, f5=3, f16=500, f35=1799),
                        0, 0).fam[5] == 0
    assert Score().step(0, feat_with(f1=30, f5=3, f16=500, f35=1800),
                        0, 0).fam[5] == 20
    assert Score().step(0, feat_with(f33=4, f32=599, f31=256), 0,
                        0).fam[6] == 15
    assert Score().step(0, feat_with(f33=3, f32=599, f31=256), 0,
                        0).fam[6] == 0
    assert Score().step(0, feat_with(f30=1), 0, 0).fam[7] == 5


def test_f7_script_needs_main_trace() -> None:
    # 5판: 스크립트 실행기 10점은 F1~F5 가운데 25점 이상인 가족이 있을 때만 더한다
    s = {"f29": 1, "f1": 30}
    v = Score().step(0, feat_with(**s), 0, 0)
    assert (v.fam[6], v.total, v.level) == (0, 0, 0)
    assert Score().step(0, feat_with(**s, f18=5), 0, 0).fam[6] == 10   # F1 25
    assert Score().step(0, feat_with(**s, f9=1), 0, 0).fam[6] == 0     # F1 15
    assert Score().step(0, feat_with(**s, f24=1), 0, 0).fam[6] == 0    # F2 10
    assert Score().step(0, feat_with(**s, f23=1), 0, 0).fam[6] == 10   # F2 45
    assert Score().step(0, feat_with(f29=1, f1=29, f18=5), 0, 0).fam[6] == 0
    v = Score().step(0, feat_with(f1=30, f5=3, f16=500, f29=1), 0, 0)  # 실제 Windows 의 잘못된 작은 창 질문
    assert (v.fam[:7], v.total, v.level) == ([0, 0, 0, 0, 0, 20, 0], 20, 0)
    v = Score().step(0, feat_with(**s, f9=8), 0, 0)
    assert (v.total, v.strong, v.level) == (60, 1, 2)
    v = Score().step(0, feat_with(**s, f9=8, f15=5, f19=20), 0, 0)
    assert (v.total, v.strong, v.level) == (100, 2, 3)


def test_f9_model_thresholds_and_ack() -> None:
    assert Score().step(0, feat_with(), 0, 192967).fam[8] == 0
    assert Score().step(0, feat_with(), 1, -1).fam[8] == 0
    assert Score().step(0, feat_with(), 1, 0).fam[8] == 10
    assert Score().step(0, feat_with(), 1, 90851).fam[8] == 10
    assert Score().step(0, feat_with(), 1, 90852).fam[8] == 20
    assert Score().step(0, feat_with(), 1, 192966).fam[8] == 20
    assert Score().step(0, feat_with(), 1, 192967).fam[8] == 30
    assert Score().step(0, feat_with(f35=1799), 1, 192967).fam[8] == 0


def test_total_strong_and_levels() -> None:
    verdict = Score().step(0, feat_with(f9=8, f25=70, f26=3), 0, 0)
    assert verdict.total == 100
    assert verdict.strong == 2
    assert verdict.level == 3

    verdict = Score().step(0, feat_with(f9=8), 0, 0)
    assert verdict.total == 50
    assert verdict.strong == 1
    assert verdict.level == 1

    verdict = Score().step(0, feat_with(f9=8, f7=1, f15=10), 0, 0)
    assert verdict.total == 60
    assert verdict.strong == 1
    assert verdict.level == 2

    verdict = Score().step(
        0, feat_with(f1=30, f5=3, f16=500, f33=4, f32=100, f31=300), 1,
        192967)
    assert verdict.total == 65
    assert verdict.strong == 0
    assert verdict.level == 1

    verdict = Score().step(0, feat_with(f38=1), 0, 0)
    assert verdict.level == 1


def test_level_hold_600s_and_clear_latch() -> None:
    score = Score()
    hot = feat_with(f9=8, f24=1)
    assert score.step(0, hot, 0, 0).level == 2
    held = score.step(1000, feat_with(), 0, 0)
    assert held.level == 2
    assert held.total == 0
    assert score.step(600000, feat_with(), 0, 0).level == 2
    assert score.step(601000, feat_with(), 0, 0).level == 0

    score = Score()
    danger = feat_with(f9=8, f23=2)
    assert score.step(0, danger, 0, 0).level == 3
    assert score.step(1000000, feat_with(), 0, 0).level == 3
    score.clear()
    assert score.step(1000000, feat_with(), 0, 0).level == 0


def test_score_wrap_time() -> None:
    score = Score()
    hot = feat_with(f9=8, f24=1)
    assert score.step(0xFFFFFF00, hot, 0, 0).level == 2
    assert score.step(0x00000100, feat_with(), 0, 0).level == 2


def test_verdict_access_forms() -> None:
    verdict = Score().step(0, feat_with(f27=1), 0, 0)
    assert isinstance(verdict, Verdict)
    assert verdict["total"] == 40
    assert verdict[1] == 40
    fam, total, strong, level = verdict
    assert fam[4] == 40
    assert (total, strong, level) == (40, 1, 1)


# ---------- 명령행과 생성기 ----------

def test_trace_cli(tmp_path: Path) -> None:
    events = [
        E(KIND_TICK, t=1000),
        E(KIND_MODIFY, t=1100, flags=F_DOC | F_PREEXIST | F_MAGIC_BAD),
        E(KIND_CREATE, t=1200, flags=F_SMALLTEXT, aux=90),
    ]
    path = tmp_path / "trace.rgl"
    write_rgl(path, events)
    script = Path(__file__).with_name("rg_ref.py")
    proc = subprocess.run(
        [sys.executable, str(script), "trace", str(path), "--every-ms", "250"],
        capture_output=True, text=True, timeout=30,
    )
    assert proc.returncode == 0, proc.stderr
    lines = [line for line in proc.stdout.splitlines() if line]
    assert lines
    for line in lines:
        left, right = line.split(" | ")
        assert len(left.split()) == 13
        assert len(right.split()) == 40
        assert all(int(value) >= 0 for value in right.split())


def test_gen_random_covers_kinds_flags_and_is_deterministic(
        tmp_path: Path) -> None:
    script = Path(__file__).with_name("gen_random.py")
    first_path = tmp_path / "first.rgl"
    second_path = tmp_path / "second.rgl"
    for out in (first_path, second_path):
        proc = subprocess.run(
            [sys.executable, str(script), str(out), "--seed", "7",
             "--n", "500"],
            capture_output=True, text=True, timeout=60,
        )
        assert proc.returncode == 0, proc.stderr
    first = read_rgl(first_path)
    second = read_rgl(second_path)
    assert len(first) == 500
    assert [ev.pack() for ev in first] == [ev.pack() for ev in second]
    assert {ev.kind for ev in first} >= set(range(1, 13))
    for bit in range(13):
        assert any(ev.flags & (1 << bit) for ev in first), bit
    assert all(ev.flags & ~0x1FFF == 0 for ev in first)