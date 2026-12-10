from __future__ import annotations

from typing import Any

from model.measure import decide, merge_family, per_family, summarize


def row(
    family: str,
    label: int,
    loss: int | None,
    max_level: int,
    missed: bool | None,
) -> dict[str, Any]:
    return {
        "run": family + "0",
        "key": family + "0",
        "family": family,
        "label": label,
        "loss": loss,
        "max_level": max_level,
        "missed": missed,
        "time_ms": None if missed else 100,
        "first2_ms": None if missed else 100,
        "records": 1,
    }


def test_summarize_counts_loss_and_benign_levels() -> None:
    results = [
        row("attack_a", 1, 10, 3, False),
        row("attack_a", 1, 20, 2, False),
        row("attack_b", 1, 30, 0, True),
        row("benign_a", 0, None, 0, None),
        row("benign_b", 0, None, 1, None),
        row("benign_c", 0, None, 2, None),
    ]
    summary = summarize(results)
    assert summary["loss_median"] == 20.0
    assert summary["loss_p90"] == 28.0
    assert summary["missed"] == 1
    assert summary["benign_max_level"] == {"0": 1, "1": 1, "2": 1, "3": 0}
    assert summary["ordinary_level1"] == 2
    assert summary["ordinary_level2"] == 1


def test_decide_adopts_with_two_family_loss_drops() -> None:
    rules_runs = [
        row("attack_a", 1, 100, 2, False),
        row("attack_b", 1, 50, 2, False),
        row("benign_a", 0, None, 1, None),
    ]
    model_runs = [
        row("attack_a", 1, 70, 2, False),
        row("attack_b", 1, 40, 2, False),
        row("benign_a", 0, None, 1, None),
    ]
    rules = summarize(rules_runs)
    model = summarize(model_runs)
    families = merge_family(per_family(rules["runs"]), per_family(model["runs"]))
    decision, reasons = decide(rules, model, families)
    assert decision == "adopt"
    assert reasons["loss_drop_ok"] is True
    assert set(reasons["families_with_20pct_loss_drop"]) == {"attack_a", "attack_b"}


def test_decide_ships_when_benign_level2_rises() -> None:
    rules_runs = [
        row("attack_a", 1, 100, 2, False),
        row("attack_b", 1, 50, 2, False),
        row("benign_a", 0, None, 1, None),
    ]
    model_runs = [
        row("attack_a", 1, 10, 2, False),
        row("attack_b", 1, 10, 2, False),
        row("benign_a", 0, None, 2, None),
    ]
    rules = summarize(rules_runs)
    model = summarize(model_runs)
    families = merge_family(per_family(rules["runs"]), per_family(model["runs"]))
    decision, reasons = decide(rules, model, families)
    assert decision == "ship without model"
    assert reasons["ordinary_level2_not_increased"] is False


def test_decide_needs_two_families() -> None:
    rules_runs = [
        row("attack_a", 1, 100, 2, False),
        row("attack_b", 1, 50, 2, False),
    ]
    model_runs = [
        row("attack_a", 1, 10, 2, False),
        row("attack_b", 1, 49, 2, False),
    ]
    rules = summarize(rules_runs)
    model = summarize(model_runs)
    families = merge_family(per_family(rules["runs"]), per_family(model["runs"]))
    decision, reasons = decide(rules, model, families)
    assert decision == "ship without model"
    assert reasons["families_with_20pct_loss_drop"] == ["attack_a"]
