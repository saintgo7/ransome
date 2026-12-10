from __future__ import annotations

import pytest

from model.split import assert_no_leak, check_no_leak, split_families


def test_no_leak_accepts_disjoint() -> None:
    assert assert_no_leak({"a"}, {"b"}, {"c"}) is True
    assert check_no_leak(["a"], ["b"], ["c"]) is True


def test_no_leak_rejects_leaking_split() -> None:
    with pytest.raises(ValueError, match="가족 누수"):
        assert_no_leak({"a", "b"}, {"b"}, {"c"})
    with pytest.raises(ValueError, match="가족 누수"):
        assert_no_leak({"a"}, {"b"}, {"a"})


def test_split_families_is_disjoint_and_deterministic() -> None:
    labels = {f"attack_{i}": 1 for i in range(10)}
    labels.update({f"benign_{i}": 0 for i in range(10)})
    first = split_families(labels, 7)
    second = split_families(labels, 7)
    assert first == second
    assert first.test_families
    assert_no_leak(first.train_families, first.val_families, first.test_families)
    assert set(first.train_families) | set(first.val_families) | set(first.test_families) == set(labels)


def test_explicit_test_families_are_held_out() -> None:
    labels = {f"attack_{i}": 1 for i in range(8)}
    labels.update({f"benign_{i}": 0 for i in range(8)})
    split = split_families(labels, 3, test_families=["attack_0", "benign_0"])
    assert set(split.test_families) == {"attack_0", "benign_0"}
    assert "attack_0" not in split.train_families
    assert "benign_0" not in split.val_families
    assert_no_leak(split.train_families, split.val_families, split.test_families)
