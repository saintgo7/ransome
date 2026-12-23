from __future__ import annotations

from llm.score import family_scores, model_family, raw_level, score_features


def _feat(**values: int) -> list[int]:
    from llm.constants import FEATURE_INDEX

    f = [0] * 40
    f[32] = 86400
    f[35] = 86400
    for name, value in values.items():
        f[FEATURE_INDEX[name]] = value
    return f


def test_empty() -> None:
    score = score_features(_feat())
    assert score.fam == [0] * 9
    assert score.total == 0
    assert score.strong == 0
    assert score.level == 0


def test_f1_max_and_level() -> None:
    f = _feat(mm_60=3, hient_low_60=8, tail_bad_60=5)
    fam = family_scores(f)
    assert fam[0] == 45
    assert fam[1:] == [0] * 8
    score = score_features(f)
    assert score.total == 45
    assert score.strong == 1
    assert score.level == 1


def test_all_strong_families() -> None:
    f = _feat(
        mm_60=8,
        mm_d24=10,
        canary_hit_600=2,
        canary_del_600=1,
        note_max_60=70,
        note_dirs_600=3,
        dblext_60=20,
        preexist_60=5,
        inhibit_600=1,
    )
    score = score_features(f)
    assert score.fam[:5] == [60, 55, 50, 40, 40]
    assert score.total == 245
    assert score.strong == 5
    assert score.level == 3


def test_f4_takes_max() -> None:
    assert family_scores(_feat(dblext_60=5, preexist_60=5))[3] == 25
    assert family_scores(_feat(newext_top_60=20, preexist_60=5))[3] == 40
    assert family_scores(_feat(dblext_60=20, newext_top_60=20, preexist_60=4))[3] == 0
    assert family_scores(_feat(ren_doc2unk_60=5))[3] == 30
    assert family_scores(_feat(cdpair_60=5))[3] == 30


def test_f3_parts() -> None:
    assert family_scores(_feat(note_max_60=70, note_dirs_600=2))[2] == 30
    assert family_scores(_feat(note_dirs_600=3))[2] == 25
    assert family_scores(_feat(note_max_60=70, note_dirs_600=3))[2] == 50


def test_f6_f7_f8_and_ack() -> None:
    f = _feat(
        mod_doc_60=30,
        dirs_60=3,
        preexist_permille_60=500,
        susp_loc=4,
        susp_age_s=599,
        susp_wr_kbps=256,
        llm_ind_600=1,
    )
    fam = family_scores(f)
    assert fam[5] == 20
    assert fam[6] == 15
    assert fam[7] == 5
    f[35] = 1799
    fam = family_scores(f)
    assert fam[5] == 0
    assert fam[6] == 15


def test_model_family() -> None:
    assert model_family(False, 200000, 86400) == 0
    assert model_family(True, 200000, 1799) == 0
    assert model_family(True, 0, 1800) == 10
    assert model_family(True, 90852, 1800) == 20
    assert model_family(True, 192967, 1800) == 30


def test_raw_level_boundaries() -> None:
    assert raw_level([60, 0, 0, 0, 0, 0, 0, 0, 0], _feat()) == 2
    assert raw_level([60, 40, 0, 0, 0, 0, 0, 0, 0], _feat()) == 3
    assert raw_level([30, 0, 0, 0, 0, 0, 0, 0, 0], _feat()) == 1
    assert raw_level([0, 0, 0, 0, 0, 0, 0, 0, 0], _feat(tamper_600=1)) == 1


def test_f7_script_needs_main_trace() -> None:
    script = {"script_host_60": 1, "mod_doc_60": 30}
    assert family_scores(_feat(**script))[6] == 0
    assert family_scores(_feat(**script, tail_bad_60=5))[6] == 10
    assert family_scores(_feat(**script, mm_60=1))[6] == 0
    score = score_features(_feat(**script, mm_60=8))
    assert (score.total, score.strong, score.level) == (60, 1, 2)
