"""배치 탐욕 생성으로 RGA1 답을 만든다.

python3 -m llm.predict --data test.jsonl --model tiny-random --out pred.jsonl --limit 3 --cpu
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any, Sequence

import torch
from tokenizers import Tokenizer
from tokenizers.decoders import ByteLevel as ByteLevelDecoder
from tokenizers.models import BPE
from tokenizers.pre_tokenizers import ByteLevel
from transformers import AutoModelForCausalLM, AutoTokenizer, PreTrainedTokenizerFast

from .guard import GpuGuard
from .prompt import build_messages, render_chat
from .util import json_dumps, read_jsonl

TINY = "tiny-random"
SPECIAL_TOKENS = ("<|pad|>", "<|im_end|>", "<|im_start|>")


def build_tiny_tokenizer() -> PreTrainedTokenizerFast:
    vocab = {ch: i for i, ch in enumerate(ByteLevel.alphabet())}
    for token in SPECIAL_TOKENS:
        if token not in vocab:
            vocab[token] = len(vocab)
    backend = Tokenizer(BPE(vocab=vocab, merges=[], unk_token=None))
    backend.pre_tokenizer = ByteLevel(add_prefix_space=False)
    backend.decoder = ByteLevelDecoder()
    tokenizer = PreTrainedTokenizerFast(
        tokenizer_object=backend,
        pad_token="<|pad|>",
        eos_token="<|im_end|>",
        additional_special_tokens=["<|im_start|>"],
    )
    tokenizer.padding_side = "left"
    return tokenizer


def build_tiny_model(seed: int = 0) -> torch.nn.Module:
    from transformers import Qwen3_5ForCausalLM, Qwen3_5TextConfig

    tokenizer = build_tiny_tokenizer()
    config = Qwen3_5TextConfig(
        vocab_size=len(tokenizer),
        hidden_size=64,
        intermediate_size=128,
        num_hidden_layers=2,
        num_attention_heads=4,
        num_key_value_heads=2,
        head_dim=16,
        linear_num_key_heads=2,
        linear_num_value_heads=4,
        linear_key_head_dim=16,
        linear_value_head_dim=16,
        linear_conv_kernel_dim=4,
        layer_types=["linear_attention", "full_attention"],
        max_position_embeddings=2048,
        pad_token_id=_token_ids(tokenizer)[0],
        eos_token_id=_token_ids(tokenizer)[1],
    )
    torch.manual_seed(seed)
    return Qwen3_5ForCausalLM(config)


def _token_ids(tokenizer: PreTrainedTokenizerFast) -> tuple[int, int]:
    pad_id = tokenizer.pad_token_id
    eos_id = tokenizer.eos_token_id
    if not isinstance(pad_id, int) or not isinstance(eos_id, int):
        raise ValueError("토크나이저에 pad/eos 토큰이 없음")
    return pad_id, eos_id


def load_for_inference(
    model_path: str,
    adapter: str | None,
    cpu: bool,
    gpu: int = 1,
) -> tuple[Any, PreTrainedTokenizerFast]:
    use_cuda = torch.cuda.is_available() and not cpu
    dtype = torch.bfloat16 if use_cuda else torch.float32
    if model_path == TINY:
        tokenizer = build_tiny_tokenizer()
        model: Any = build_tiny_model()
    else:
        tokenizer = AutoTokenizer.from_pretrained(model_path)
        if tokenizer.pad_token_id is None:
            tokenizer.pad_token = tokenizer.eos_token
        tokenizer.padding_side = "left"
        model = AutoModelForCausalLM.from_pretrained(model_path, dtype=dtype)
    if adapter:
        from peft import PeftModel

        model = PeftModel.from_pretrained(model, adapter, is_trainable=False)
    if use_cuda:
        model = model.to(torch.device(f"cuda:{gpu}"))  # type: ignore[arg-type]
    model.eval()
    return model, tokenizer


def _existing_ids(path: Path) -> set[str]:
    if not path.exists():
        return set()
    ids: set[str] = set()
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            value = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(value, dict) and isinstance(value.get("id"), str):
            ids.add(value["id"])
    return ids


def predict(
    data: Path,
    model_path: str,
    out: Path,
    adapter: str | None = None,
    cpu: bool = False,
    limit: int | None = None,
    batch_size: int = 4,
    max_new_tokens: int = 512,
    gpu: int = 1,
    mem_fraction: float | None = None,
) -> int:
    if not cpu:
        if gpu not in (1, 2, 3):
            raise ValueError("GPU 는 1, 2, 3 가운데 하나여야 한다")
        if mem_fraction is None or not 0.0 < mem_fraction <= 0.40:
            raise ValueError("메모리 상한은 0 보다 크고 0.40 이하여야 한다")
        if not torch.cuda.is_available():
            raise ValueError("CUDA 를 쓸 수 없다")
        torch.cuda.set_device(gpu)
        torch.cuda.set_per_process_memory_fraction(mem_fraction, gpu)
    rows = read_jsonl(data)
    done = _existing_ids(out)
    target = len(rows) if limit is None else min(limit, len(rows))
    done_in_data = sum(1 for row in rows if str(row.get("id")) in done)
    if done_in_data >= target:
        return 0
    pending = [row for row in rows if str(row.get("id")) not in done]
    pending = pending[: max(0, target - done_in_data)]
    if not pending:
        return 0
    model, tokenizer = load_for_inference(model_path, adapter, cpu, gpu)
    guard = GpuGuard(enabled=not cpu, gpu_index=gpu, log=lambda entry: print(json_dumps(entry), flush=True))
    device = next(model.parameters()).device
    out.parent.mkdir(parents=True, exist_ok=True)
    written = 0
    with out.open("a", encoding="utf-8", newline="\n") as handle:
        for start in range(0, len(pending), batch_size):
            guard.wait_if_busy()
            batch = pending[start : start + batch_size]
            prompts = [
                render_chat(build_messages(row["input"]))  # type: ignore[arg-type]
                for row in batch
            ]
            encoded = tokenizer(
                prompts,
                return_tensors="pt",
                padding=True,
                add_special_tokens=False,
            )
            input_ids = encoded["input_ids"].to(device)
            attention = encoded["attention_mask"].to(device)
            with torch.inference_mode():
                generated = model.generate(
                    input_ids=input_ids,
                    attention_mask=attention,
                    do_sample=False,
                    num_beams=1,
                    max_new_tokens=max_new_tokens,
                    pad_token_id=tokenizer.pad_token_id,
                    eos_token_id=tokenizer.eos_token_id,
                )
            prompt_width = input_ids.shape[1]
            for i, row in enumerate(batch):
                new_tokens = generated[i, prompt_width:]
                raw = tokenizer.decode(new_tokens, skip_special_tokens=True)
                handle.write(json_dumps({"id": str(row.get("id")), "raw": raw}) + "\n")
                written += 1
            handle.flush()
    return written


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="RGA1 배치 생성")
    parser.add_argument("--data", required=True, type=Path)
    parser.add_argument("--model", required=True)
    parser.add_argument("--adapter")
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--limit", type=int)
    parser.add_argument("--batch", type=int, default=4)
    parser.add_argument("--max-new-tokens", type=int, default=512)
    parser.add_argument("--cpu", action="store_true")
    parser.add_argument("--gpu", type=int, default=1)
    parser.add_argument("--mem-fraction", type=float)
    args = parser.parse_args(argv)
    predict(
        args.data,
        args.model,
        args.out,
        adapter=args.adapter,
        cpu=args.cpu,
        limit=args.limit,
        batch_size=args.batch,
        max_new_tokens=args.max_new_tokens,
        gpu=args.gpu,
        mem_fraction=args.mem_fraction,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())