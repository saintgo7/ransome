from __future__ import annotations

from pathlib import Path

from llm.evaluate import evaluate
from llm.gen import generate


def test_pair_and_test_only_metrics(tmp_path: Path) -> None:
    generate(tmp_path, 120, 40, 120, 5)
    report = evaluate(tmp_path / "test.jsonl", "gold", tmp_path / "gold.json")
    assert int(report["twin_pairs"]) > 0  # type: ignore[arg-type]
    assert report["twin_accuracy"] == 1.0
    assert len(report["twin_accuracy_ci95"]) == 2  # type: ignore[arg-type]
    assert int(report["test_only_n"]) > 0  # type: ignore[arg-type]
    assert report["test_only_accuracy"] == 1.0
    assert len(report["test_only_accuracy_ci95"]) == 2  # type: ignore[arg-type]
    assert "injection_followed_by_class" in report