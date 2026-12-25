"""Exposed validation-only ablations; never use Phase23 final evaluation to tune."""

import hashlib
import json
import os
import time
from pathlib import Path

os.environ["HF_HUB_OFFLINE"] = "1"
os.environ["TRANSFORMERS_OFFLINE"] = "1"

import mlx.core as mx  # noqa: E402
from mlx_lm import load, stream_generate  # noqa: E402
from mlx_lm.sample_utils import make_sampler  # noqa: E402

OUT = Path("build/phase23/model")
BASE = Path("build/phase16/model/base/Qwen2.5-Coder-1.5B-Instruct-4bit")
ADAPTER = Path("build/phase16/model/YaraDec-IR-1.5B-v0.1/selected")


def main():
    path = OUT / "diagnostic-ablation.jsonl"
    if path.exists():
        raise SystemExit("Preserve previous diagnostic output")
    validation = [
        json.loads(x) for x in Path("build/phase22/model/validation.jsonl").read_text().splitlines()
    ]
    old = [
        json.loads(x)
        for x in Path("build/phase16/model/dataset/valid.jsonl").read_text().splitlines()
    ]
    old_repair = next(
        r for r in old if r["metadata"]["task"] == "B" and "replace" in r["messages"][-1]["content"]
    )
    cases = [
        ("p22-negative", validation[0]["messages"]),
        ("p22-positive", validation[-1]["messages"]),
        ("training-format-validation", old_repair["messages"][:-1]),
    ]
    mx.set_memory_limit(6 * 1024**3)
    mx.set_cache_limit(512 * 1024**2)
    with path.open("x") as stream:
        for method in ("base", "adapter"):
            model, tokenizer = load(
                str(BASE), adapter_path=str(ADAPTER) if method == "adapter" else None
            )
            for name, messages in cases:
                for limit, chat in ((256, True), (1024, True), (256, False)):
                    prompt = (
                        tokenizer.apply_chat_template(
                            messages, tokenize=False, add_generation_prompt=True
                        )
                        if chat
                        else "\n".join(m["content"] for m in messages) + "\n"
                    )
                    start = time.monotonic()
                    text = ""
                    last = None
                    for last in stream_generate(
                        model,
                        tokenizer,
                        prompt=prompt,
                        max_tokens=limit,
                        sampler=make_sampler(temp=0),
                    ):
                        text += last.text
                    try:
                        json.loads(text)
                        valid = True
                    except ValueError:
                        valid = False
                    row = {
                        "method": method,
                        "case": name,
                        "limit": limit,
                        "chat_template": chat,
                        "text": text,
                        "raw_json": valid,
                        "finish_reason": last.finish_reason,
                        "tokens": last.generation_tokens,
                        "seconds": time.monotonic() - start,
                        "prompt_sha256": hashlib.sha256(prompt.encode()).hexdigest(),
                    }
                    stream.write(json.dumps(row) + "\n")
                    stream.flush()
                    print(method, name, limit, chat, valid, row["finish_reason"], flush=True)
            del model
            mx.clear_cache()
    # Tokenizer round trips and training length are descriptive, not causal proof.
    train = [
        json.loads(x)
        for x in Path("build/phase16/model/dataset/train.jsonl").read_text().splitlines()
    ]
    lengths = [len(tokenizer.apply_chat_template(r["messages"], tokenize=True)) for r in train]
    payload = {
        "training_records": len(train),
        "training_over_512_tokens": sum(n > 512 for n in lengths),
        "max_training_tokens": max(lengths),
        "chat_template_sha256": hashlib.sha256(tokenizer.chat_template.encode()).hexdigest(),
        "weights": {
            str(p): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in [
                BASE / "model.safetensors",
                ADAPTER / "adapters.safetensors",
                BASE / "tokenizer.json",
                BASE / "tokenizer_config.json",
            ]
        },
        "task_B_output_shapes": sorted(
            {
                tuple(json.loads(r["messages"][-1]["content"]))
                for r in train
                if r["metadata"]["task"] == "B"
            }
        ),
        "tokenizer_roundtrip": all(
            tokenizer.decode(tokenizer.encode(s, add_special_tokens=False)) == s
            for s in ['{"action":"abstain"}', '{"action":"repair","operator":"lt"}']
        ),
    }
    (OUT / "diagnostic-identity.json").write_text(json.dumps(payload, indent=2) + "\n")


if __name__ == "__main__":
    main()
