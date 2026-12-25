"""Offline generation only; scoring runs separately after both outputs are fixed."""

import argparse
import hashlib
import json
import os
import time
from pathlib import Path

os.environ["HF_HUB_OFFLINE"] = "1"
os.environ["TRANSFORMERS_OFFLINE"] = "1"

import mlx.core as mx  # noqa: E402
from mlx_lm import generate, load  # noqa: E402
from mlx_lm.sample_utils import make_sampler  # noqa: E402

ROOT = Path("build/phase22/model")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--adapter", action="store_true")
    args = parser.parse_args()
    name = "adapter" if args.adapter else "base"
    output = ROOT / (name + "-outputs.jsonl")
    if output.exists():
        raise SystemExit("Preserve existing inference; refuse overwrite")
    protocol = json.loads((ROOT / "protocol.json").read_text())
    frozen = next(r for r in protocol["splits"] if r["split"] == "heldout")
    assert hashlib.sha256(Path(frozen["path"]).read_bytes()).hexdigest() == frozen["sha256"]
    mx.set_memory_limit(6 * 1024**3)
    mx.set_cache_limit(512 * 1024**2)
    model, tokenizer = load(
        "build/phase16/model/base/Qwen2.5-Coder-1.5B-Instruct-4bit",
        adapter_path="build/phase16/model/YaraDec-IR-1.5B-v0.1/selected" if args.adapter else None,
    )
    sampler = make_sampler(temp=0.0)
    with output.open("x") as stream:
        for line in Path(frozen["path"]).read_text().splitlines():
            record = json.loads(line)
            prompt = tokenizer.apply_chat_template(
                record["messages"], tokenize=False, add_generation_prompt=True
            )
            start = time.monotonic()
            answer = generate(
                model, tokenizer, prompt=prompt, max_tokens=256, sampler=sampler, verbose=False
            )
            row = {"id": record["id"], "output": answer, "seconds": time.monotonic() - start}
            stream.write(json.dumps(row) + "\n")
            stream.flush()
            print(name, record["id"], round(row["seconds"], 2), flush=True)
    (ROOT / (name + "-inference.json")).write_text(
        json.dumps(
            {
                "method": name,
                "dataset_sha256": frozen["sha256"],
                "protocol_sha256": hashlib.sha256(
                    (ROOT / "protocol.json").read_bytes()
                ).hexdigest(),
                "outputs_sha256": hashlib.sha256(output.read_bytes()).hexdigest(),
                "generation": protocol["generation"],
                "mlx_peak_bytes": mx.get_peak_memory(),
                "no_training": True,
                "offline": True,
            },
            indent=2,
        )
        + "\n"
    )


if __name__ == "__main__":
    main()
