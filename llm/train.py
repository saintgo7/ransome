"""LoRA 지도 미세조정. 순수 PyTorch 반복문이다.

python3 -m llm.train --data DIR --model tiny-random --out DIR --cpu --steps 4 --batch 2
"""
from __future__ import annotations

import argparse
import math
import random
from contextlib import nullcontext
from pathlib import Path
from typing import Any, Sequence

import torch
from transformers import AutoModelForCausalLM, AutoTokenizer

from .guard import GpuGuard
from .predict import TINY, build_tiny_model, build_tiny_tokenizer
from .prompt import answer_text, build_messages, render_chat
from .util import json_dumps, read_jsonl

LORA_SUFFIXES = (
    "q_proj",
    "k_proj",
    "v_proj",
    "o_proj",
    "gate_proj",
    "up_proj",
    "down_proj",
    "in_proj_qkv",
    "in_proj_qkvz",
    "in_proj_z",
    "in_proj_b",
    "in_proj_a",
    "in_proj_ba",
    "out_proj",
)


def encode_example(
    tokenizer: Any,
    messages: Sequence[dict[str, str]],
    answer: dict[str, object],
    max_length: int = 2048,
) -> dict[str, object]:
    """프롬프트는 -100 으로 가리고 답 토큰만 손실에 넣는다."""
    prompt_ids = list(tokenizer.encode(render_chat(messages), add_special_tokens=False))
    eos_id = tokenizer.eos_token_id
    if not isinstance(eos_id, int):
        raise ValueError("토크나이저에 eos 토큰이 없음")
    answer_ids = list(tokenizer.encode(answer_text(answer), add_special_tokens=False)) + [eos_id]
    if len(answer_ids) >= max_length:
        answer_ids = answer_ids[: max_length - 1] + [eos_id]
        prompt_ids = []
    elif len(prompt_ids) + len(answer_ids) > max_length:
        prompt_ids = prompt_ids[-(max_length - len(answer_ids)) :]
    input_ids = prompt_ids + answer_ids
    labels = [-100] * len(prompt_ids) + list(answer_ids)
    return {
        "input_ids": input_ids,
        "labels": labels,
        "answer_start": len(prompt_ids),
        "answer_len": len(answer_ids),
    }


def _collate(batch: Sequence[dict[str, object]], pad_id: int) -> dict[str, torch.Tensor]:
    longest = max(len(item["input_ids"]) for item in batch)  # type: ignore[arg-type]
    input_ids: list[list[int]] = []
    labels: list[list[int]] = []
    attention: list[list[int]] = []
    for item in batch:
        ids = list(item["input_ids"])  # type: ignore[arg-type]
        labs = list(item["labels"])  # type: ignore[arg-type]
        pad = longest - len(ids)
        input_ids.append(ids + [pad_id] * pad)
        labels.append(labs + [-100] * pad)
        attention.append([1] * len(ids) + [0] * pad)
    return {
        "input_ids": torch.tensor(input_ids, dtype=torch.long),
        "labels": torch.tensor(labels, dtype=torch.long),
        "attention_mask": torch.tensor(attention, dtype=torch.long),
    }


def _lora_targets(model: Any) -> list[str]:
    targets: list[str] = []
    for name, _ in model.named_modules():
        if "visual" in name or "lm_head" in name:
            continue
        if name.endswith(LORA_SUFFIXES):
            targets.append(name)
    if not targets:
        raise ValueError("LoRA 를 붙일 투영층을 찾지 못함")
    return targets


def _load_base(model_path: str, cpu: bool) -> tuple[Any, Any]:
    use_cuda = torch.cuda.is_available() and not cpu
    dtype = torch.bfloat16 if use_cuda else torch.float32
    if model_path == TINY:
        return build_tiny_model(), build_tiny_tokenizer()
    tokenizer = AutoTokenizer.from_pretrained(model_path)
    if tokenizer.pad_token_id is None:
        tokenizer.pad_token = tokenizer.eos_token
    model = AutoModelForCausalLM.from_pretrained(model_path, dtype=dtype)
    return model, tokenizer


def _loss_on_batch(model: Any, batch: dict[str, torch.Tensor], device: torch.device, use_autocast: bool) -> torch.Tensor:
    moved = {key: value.to(device) for key, value in batch.items()}
    context = torch.autocast(device_type="cuda", dtype=torch.bfloat16) if use_autocast else nullcontext()
    with context:
        output = model(**moved)
    loss = output.loss
    if not isinstance(loss, torch.Tensor):
        raise TypeError("모델이 손실을 내지 않음")
    return loss


def _evaluate_loss(
    model: Any,
    examples: Sequence[dict[str, object]],
    pad_id: int,
    batch_size: int,
    device: torch.device,
    use_autocast: bool,
) -> float:
    model.eval()
    total = 0.0
    count = 0
    with torch.inference_mode():
        for start in range(0, len(examples), batch_size):
            batch = _collate(examples[start : start + batch_size], pad_id)
            loss = _loss_on_batch(model, batch, device, use_autocast)
            total += float(loss)
            count += 1
    model.train()
    return total / count if count else 0.0


def _save(
    out: Path,
    model: Any,
    tokenizer: Any,
    optimizer: Any,
    scheduler: Any,
    step: int,
) -> None:
    out.mkdir(parents=True, exist_ok=True)
    model.save_pretrained(out)
    tokenizer.save_pretrained(out)
    tmp = out / "checkpoint.tmp"
    torch.save(
        {
            "step": step,
            "optimizer": optimizer.state_dict(),
            "scheduler": scheduler.state_dict(),
        },
        tmp,
    )
    tmp.replace(out / "checkpoint.pt")


def train(
    data: Path,
    model_path: str,
    out: Path,
    gpu: int = 1,
    mem_fraction: float | None = None,
    cpu: bool = False,
    steps: int = 100,
    batch_size: int = 2,
    lr: float = 2e-4,
    rank: int = 16,
    resume: bool = False,
    val_every: int = 50,
    save_every: int = 100,
    max_length: int = 2048,
    seed: int = 0,
) -> int:
    if not cpu:
        if gpu not in (1, 2, 3):
            print("GPU 는 1, 2, 3 가운데 하나여야 한다", flush=True)
            return 2
        if mem_fraction is None or not 0.0 < mem_fraction <= 0.40:
            print("메모리 상한은 0 보다 크고 0.40 이하여야 한다", flush=True)
            return 2
        if not torch.cuda.is_available():
            print("CUDA 를 쓸 수 없다", flush=True)
            return 2
        torch.cuda.set_device(gpu)
        torch.cuda.set_per_process_memory_fraction(mem_fraction, gpu)

    random.seed(seed)
    torch.manual_seed(seed)
    train_rows = read_jsonl(data / "train.jsonl")
    val_path = data / "val.jsonl"
    val_rows = read_jsonl(val_path) if val_path.exists() else train_rows[: max(1, len(train_rows) // 10)]

    model, tokenizer = _load_base(model_path, cpu)
    if tokenizer.pad_token_id is None:
        tokenizer.pad_token = tokenizer.eos_token
    pad_id = tokenizer.pad_token_id
    if not isinstance(pad_id, int):
        raise ValueError("토크나이저에 pad 토큰이 없음")

    from peft import LoraConfig, PeftModel, get_peft_model

    adapter_file = out / "adapter_model.safetensors"
    if resume and adapter_file.exists():
        model = PeftModel.from_pretrained(model, out, is_trainable=True)
    else:
        config = LoraConfig(
            r=rank,
            lora_alpha=rank * 2,
            lora_dropout=0.05,
            bias="none",
            task_type="CAUSAL_LM",
            target_modules=_lora_targets(model),
        )
        model = get_peft_model(model, config)
    if hasattr(model, "enable_input_require_grads"):
        model.enable_input_require_grads()
    model.gradient_checkpointing_enable(gradient_checkpointing_kwargs={"use_reentrant": False})
    if hasattr(model, "config"):
        model.config.use_cache = False

    device = torch.device("cpu" if cpu or not torch.cuda.is_available() else f"cuda:{gpu}")
    model = model.to(device)  # type: ignore[arg-type]
    model.train()

    def training_answer(row: dict[str, object]) -> dict[str, object]:
        gold_answer = row.get("gold")
        if not isinstance(gold_answer, dict):
            raise TypeError("학습 자료에 gold 가 없음")
        answer: dict[str, object] = {str(key): value for key, value in gold_answer.items()}
        answer["source"] = "model"
        return answer

    train_examples = [
        encode_example(tokenizer, build_messages(row["input"]), training_answer(row), max_length)  # type: ignore[arg-type]
        for row in train_rows
    ]
    val_examples = [
        encode_example(tokenizer, build_messages(row["input"]), training_answer(row), max_length)  # type: ignore[arg-type]
        for row in val_rows
    ]

    trainable = [p for p in model.parameters() if p.requires_grad]
    optimizer = torch.optim.AdamW(trainable, lr=lr)
    scheduler = torch.optim.lr_scheduler.LambdaLR(
        optimizer,
        lr_lambda=lambda current: 0.5 * (1.0 + math.cos(math.pi * min(current, steps) / max(1, steps))),
    )

    start_step = 0
    checkpoint = out / "checkpoint.pt"
    if resume and checkpoint.exists():
        state = torch.load(checkpoint, map_location="cpu", weights_only=False)
        start_step = int(state.get("step", 0))
        optimizer.load_state_dict(state["optimizer"])
        scheduler.load_state_dict(state["scheduler"])

    out.mkdir(parents=True, exist_ok=True)
    log_mode = "a" if resume else "w"
    log_handle = (out / "train_log.jsonl").open(log_mode, encoding="utf-8", newline="\n")

    def log(entry: dict[str, object]) -> None:
        log_handle.write(json_dumps(entry) + "\n")
        log_handle.flush()

    log(
        {
            "kind": "config",
            "model": model_path,
            "gpu": gpu,
            "cpu": cpu,
            "mem_fraction": mem_fraction,
            "steps": steps,
            "batch": batch_size,
            "lr": lr,
            "rank": rank,
            "max_length": max_length,
        }
    )
    guard = GpuGuard(enabled=not cpu, gpu_index=gpu, log=log)
    rng = random.Random(seed)
    order = list(range(len(train_examples)))
    rng.shuffle(order)
    position = 0
    use_autocast = not cpu and torch.cuda.is_available()
    step = start_step
    try:
        while step < steps:
            guard.wait_if_busy()
            if position + batch_size > len(order):
                order = list(range(len(train_examples)))
                rng.shuffle(order)
                position = 0
            indices = order[position : position + batch_size]
            position += batch_size
            batch = _collate([train_examples[i] for i in indices], pad_id)
            optimizer.zero_grad(set_to_none=True)
            loss = _loss_on_batch(model, batch, device, use_autocast)
            loss.backward()
            torch.nn.utils.clip_grad_norm_(trainable, 1.0)
            optimizer.step()
            scheduler.step()
            step += 1
            log(
                {
                    "kind": "train",
                    "step": step,
                    "loss": float(loss.detach()),
                    "lr": scheduler.get_last_lr()[0],
                }
            )
            if val_every > 0 and step % val_every == 0:
                val_loss = _evaluate_loss(model, val_examples, pad_id, batch_size, device, use_autocast)
                log({"kind": "val", "step": step, "val_loss": val_loss})
            if save_every > 0 and step % save_every == 0 and step < steps:
                _save(out, model, tokenizer, optimizer, scheduler, step)
        _save(out, model, tokenizer, optimizer, scheduler, step)
        if val_every > 0 and val_examples and step % val_every != 0:
            val_loss = _evaluate_loss(model, val_examples, pad_id, batch_size, device, use_autocast)
            log({"kind": "val", "step": step, "val_loss": val_loss})
        log({"kind": "done", "step": step})
    finally:
        log_handle.close()
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="RGA1 LoRA 학습")
    parser.add_argument("--data", required=True, type=Path)
    parser.add_argument("--model", required=True)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--gpu", type=int, default=1)
    parser.add_argument("--mem-fraction", type=float)
    parser.add_argument("--cpu", action="store_true")
    parser.add_argument("--steps", type=int, default=100)
    parser.add_argument("--batch", type=int, default=2)
    parser.add_argument("--lr", type=float, default=2e-4)
    parser.add_argument("--rank", type=int, default=16)
    parser.add_argument("--resume", action="store_true")
    parser.add_argument("--val-every", type=int, default=50)
    parser.add_argument("--save-every", type=int, default=100)
    parser.add_argument("--max-length", type=int, default=2048)
    parser.add_argument("--seed", type=int, default=0)
    args = parser.parse_args(argv)
    return train(
        data=args.data,
        model_path=args.model,
        out=args.out,
        gpu=args.gpu,
        mem_fraction=args.mem_fraction,
        cpu=args.cpu,
        steps=args.steps,
        batch_size=args.batch,
        lr=args.lr,
        rank=args.rank,
        resume=args.resume,
        val_every=args.val_every,
        save_every=args.save_every,
        max_length=args.max_length,
        seed=args.seed,
    )


if __name__ == "__main__":
    raise SystemExit(main())