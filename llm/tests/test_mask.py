from __future__ import annotations

from llm.predict import build_tiny_tokenizer
from llm.prompt import answer_text, build_messages, render_chat
from llm.train import encode_example


def test_loss_mask_covers_exactly_answer() -> None:
    tokenizer = build_tiny_tokenizer()
    rgi = {
        "schema": "RGI1",
        "incident_id": "T-1",
        "agent_id": "AG-1",
        "host": "ACC-PC-01",
        "os_code": "W10",
        "wall": 1765000000000,
        "level": 2,
        "total": 60,
        "fam": [35, 0, 0, 0, 0, 20, 5, 0, 0],
        "feat": [0] * 40,
        "timeline": [{"dt_ms": -1000, "level": 2}],
        "paths": ["C:\\Users\\%U%\\Documents\\a.docx"],
        "suspects": [{"image": "C:\\Users\\%U%\\AppData\\Local\\Temp\\7z.exe", "pid": 1, "age_s": 10, "wr_kbps": 300, "loc": 4}],
        "cmds": ["vssadmin delete shadows /all /quiet"],
        "caps": 127,
        "test_flag": 0,
    }
    answer = {
        "schema": "RGA1",
        "source": "model",
        "verdict": "ransom_likely",
        "benign_hypothesis": "none",
        "evidence": [{"field": "feat.mm_60", "text": "mm_60=3"}],
        "summary_ko": "랜섬웨어로 판단합니다.",
        "next_steps": [1, 2, 7],
        "confidence": 80,
    }
    messages = build_messages(rgi)
    encoded = encode_example(tokenizer, messages, answer)
    input_ids = encoded["input_ids"]
    labels = encoded["labels"]
    start = encoded["answer_start"]
    assert isinstance(input_ids, list) and isinstance(labels, list)
    assert isinstance(start, int)
    assert start == len(tokenizer.encode(render_chat(messages), add_special_tokens=False))
    assert all(x == -100 for x in labels[:start])
    assert all(x != -100 for x in labels[start:])
    expected = list(tokenizer.encode(answer_text(answer), add_special_tokens=False)) + [tokenizer.eos_token_id]
    assert input_ids[start:] == expected
    assert labels[start:] == expected
    assert encoded["answer_len"] == len(expected)


def test_truncation_keeps_answer_mask() -> None:
    tokenizer = build_tiny_tokenizer()
    messages = [{"role": "user", "content": "가" * 5000}]
    answer = {
        "schema": "RGA1",
        "source": "model",
        "verdict": "unclear",
        "benign_hypothesis": "other",
        "evidence": [{"field": "feat.mm_60", "text": "mm_60=0"}],
        "summary_ko": "판단 보류입니다.",
        "next_steps": [8],
        "confidence": 30,
    }
    encoded = encode_example(tokenizer, messages, answer, max_length=128)
    labels = encoded["labels"]
    start = encoded["answer_start"]
    assert isinstance(labels, list) and isinstance(start, int)
    assert len(labels) == 128
    assert all(x == -100 for x in labels[:start])
    assert all(x != -100 for x in labels[start:])