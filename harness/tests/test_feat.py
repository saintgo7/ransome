from __future__ import annotations

import csv
import io
from pathlib import Path

from helpers import event, run, write_rgl  # type: ignore

NAMES = (
    "mod_doc_10 mod_doc_60 create_60 delete_60 rename_60 dirs_60 exts_60 "
    "overflow_60 mm_10 mm_60 mm_600 mm_d24 hient_low_60 sampled_60 "
    "mm_permille_60 preexist_60 preexist_permille_60 ent_head_avg_60 "
    "tail_bad_60 dblext_60 newext_top_60 ren_doc2unk_60 cdpair_60 "
    "canary_hit_600 canary_del_600 note_max_60 note_dirs_600 inhibit_600 "
    "proc_new_60 script_host_60 llm_ind_600 susp_wr_kbps susp_age_s "
    "susp_loc mod_kb_60 ack_age_s src_caps elevated tamper_600 rsv"
).split()


def test_header_and_steps(tmp_path: Path) -> None:
    f = tmp_path / "a.rgl"
    write_rgl(
        f,
        [
            event(t_ms=1000, kind=2, flags=0x40),
            event(t_ms=2500, kind=2, flags=0x42),
        ],
    )
    p = run("rgfeat", f, "--every-ms", "500")
    assert p.returncode == 0, p.stderr
    rows = list(csv.reader(io.StringIO(p.stdout)))
    assert rows[0] == ["t_ms", *NAMES]
    assert [int(r[0]) for r in rows[1:]] == [1000, 1500, 2000, 2500]
    assert all(len(r) == 41 for r in rows)
    # 대역 코어: mod_doc_60(1) 과 mm_60(9) 만 채운다.
    assert rows[1][1 + 1] == "1"
    assert rows[1][1 + 9] == "0"
    assert rows[4][1 + 1] == "2"
    assert rows[4][1 + 9] == "1"


def test_every_ms_must_be_positive(tmp_path: Path) -> None:
    f = tmp_path / "a.rgl"
    write_rgl(f, [event(t_ms=1, kind=2)])
    assert run("rgfeat", f, "--every-ms", "0").returncode == 2


def test_empty_file_has_header_only(tmp_path: Path) -> None:
    f = tmp_path / "empty.rgl"
    write_rgl(f, [])
    p = run("rgfeat", f)
    assert p.returncode == 0, p.stderr
    rows = list(csv.reader(io.StringIO(p.stdout)))
    assert rows == [["t_ms", *NAMES]]
