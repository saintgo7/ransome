"""실행·가족 단위 분할과 누수 검사."""

from __future__ import annotations

import random
from dataclasses import dataclass
from typing import Iterable, Mapping, Sequence


@dataclass(frozen=True)
class Split:
    train_families: tuple[str, ...]
    val_families: tuple[str, ...]
    test_families: tuple[str, ...]


def assert_no_leak(
    train_families: Iterable[str],
    val_families: Iterable[str],
    test_families: Iterable[str],
) -> bool:
    """세 집합이 서로소임을 보인다. 겹치면 ValueError."""
    train = set(train_families)
    val = set(val_families)
    test = set(test_families)
    overlap = (train & val) | (train & test) | (val & test)
    if overlap:
        raise ValueError(f"가족 누수: {sorted(overlap)}")
    return True


check_no_leak = assert_no_leak


def _counts(n: int, test_fraction: float, val_fraction: float, explicit_test: bool) -> tuple[int, int]:
    if n <= 0:
        return 0, 0
    if explicit_test:
        n_val = max(1, int(round(val_fraction * n))) if n >= 2 else 0
        n_val = min(n_val, n - 1)
        return 0, n_val
    n_test = max(1, int(round(test_fraction * n))) if n >= 2 else 0
    n_test = min(n_test, n - 1)
    n_val = max(1, int(round(val_fraction * n))) if n - n_test >= 2 else 0
    if n_test + n_val > n - 1:
        n_val = max(0, n - 1 - n_test)
    return n_test, n_val


def split_families(
    family_labels: Mapping[str, int],
    seed: int,
    test_families: Iterable[str] = (),
    val_fraction: float = 0.2,
    test_fraction: float = 0.2,
) -> Split:
    """가족을 이름표 층화로 나눈다. test_families 를 주면 그것만 시험이다."""
    explicit = set(test_families)
    remaining = set(family_labels) - explicit
    train: set[str] = set()
    val: set[str] = set()
    test: set[str] = set(explicit)

    by_label: dict[int, list[str]] = {0: [], 1: []}
    for family in remaining:
        by_label.setdefault(int(family_labels[family]), []).append(family)

    for label in sorted(by_label):
        names = sorted(by_label[label])
        random.Random(seed * 1009 + label).shuffle(names)
        n_test, n_val = _counts(
            len(names), test_fraction, val_fraction, bool(explicit)
        )
        if explicit:
            val.update(names[:n_val])
            train.update(names[n_val:])
        else:
            test.update(names[:n_test])
            val.update(names[n_test : n_test + n_val])
            train.update(names[n_test + n_val :])

    if not test:
        raise ValueError("시험 가족이 없습니다")
    if not train:
        raise ValueError("학습 가족이 없습니다")
    assert_no_leak(train, val, test)
    return Split(
        train_families=tuple(sorted(train)),
        val_families=tuple(sorted(val)),
        test_families=tuple(sorted(test)),
    )


def families_of(runs: Sequence[object], attr: str = "family") -> dict[str, int]:
    labels: dict[str, int] = {}
    for run in runs:
        family = str(getattr(run, attr))
        label = int(getattr(run, "label"))
        if family in labels and labels[family] != label:
            raise ValueError(f"한 가족에 이름표가 둘입니다: {family}")
        labels[family] = label
    return labels
