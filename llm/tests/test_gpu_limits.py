"""GPU 를 같이 쓰는 장비에서 상한 없이 도는 일을 막는다."""
from __future__ import annotations

from pathlib import Path

import pytest

from llm.predict import predict
from llm.prompt import render_chat


@pytest.mark.parametrize(("gpu", "fraction"), [(0, 0.3), (4, 0.3), (1, None), (1, 0.0), (1, 0.41)])
def test_predict_refuses_without_limits(tmp_path: Path, gpu: int, fraction: float | None) -> None:
    with pytest.raises(ValueError):
        predict(tmp_path / "없음.jsonl", "tiny-random", tmp_path / "o.jsonl", gpu=gpu, mem_fraction=fraction)


def test_chat_matches_model_template_without_thinking() -> None:
    text = render_chat([{"role": "user", "content": "x"}])
    assert text == "<|im_start|>user\nx<|im_end|>\n<|im_start|>assistant\n<think>\n\n</think>\n\n"
