"""Offline local measurement. The runner sees frozen public messages, never key files."""

import argparse
import gc
import hashlib
import json
import os
import resource
import time
from pathlib import Path

os.environ["HF_HUB_OFFLINE"] = "1"
os.environ["TRANSFORMERS_OFFLINE"] = "1"
import mlx.core as mx
from mlx_lm import load, stream_generate
from mlx_lm.sample_utils import make_sampler

OUT = Path("build/phase24/model")


def main():
    global OUT
    parser = argparse.ArgumentParser()
    parser.add_argument("--experiment", type=Path, default=OUT)
    OUT = parser.parse_args().experiment
    protocol = json.loads((OUT / "protocol.json").read_text())
    mx.set_memory_limit(10 * 1024**3)
    mx.set_cache_limit(256 * 1024**2)
    models = {
        "adapter-1.5b": (
            "build/phase16/model/base/Qwen2.5-Coder-1.5B-Instruct-4bit",
            "build/phase16/model/YaraDec-IR-1.5B-v0.1/selected",
        ),
        "larger-7b": ("build/phase24/model/Qwen2.5-Coder-7B-Instruct-4bit", None),
    }
    (OUT / "outputs").mkdir(exist_ok=True)
    measurements = []
    for name, (path, adapter) in models.items():
        gc.collect()
        mx.clear_cache()
        mx.reset_peak_memory()
        begin = time.monotonic()
        model, tokenizer = load(path, adapter_path=adapter)
        mx.eval(model.parameters())
        load_seconds = time.monotonic() - begin
        identity = {
            str(p): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in Path(path).glob("*")
            if p.suffix in (".safetensors", ".json")
        }
        if adapter:
            identity.update(
                {
                    str(p): hashlib.sha256(p.read_bytes()).hexdigest()
                    for p in Path(adapter).glob("*.safetensors")
                }
            )
        for split, expected in protocol["splits"].items():
            p = OUT / (split + ".jsonl")
            assert hashlib.sha256(p.read_bytes()).hexdigest() == expected
            with (OUT / "outputs" / (name + "-" + split + ".jsonl")).open("x") as stream:
                for row in map(json.loads, p.read_text().splitlines()):
                    prompt = tokenizer.apply_chat_template(
                        row["messages"], tokenize=False, add_generation_prompt=True
                    )
                    start = time.monotonic()
                    answer = ""
                    for last in stream_generate(
                        model,
                        tokenizer,
                        prompt=prompt,
                        max_tokens=protocol["max_tokens"],
                        sampler=make_sampler(temp=0),
                    ):
                        answer += last.text
                    result = {
                        "id": row["id"],
                        "output": answer,
                        "seconds": time.monotonic() - start,
                        "finish_reason": last.finish_reason,
                        "generation_tokens": last.generation_tokens,
                        "prompt_tokens": last.prompt_tokens,
                    }
                    stream.write(json.dumps(result) + "\n")
                    stream.flush()
                    print(name, split, row["id"], last.finish_reason, flush=True)
        measurements.append(
            {
                "model": name,
                "first_load_seconds": load_seconds,
                "load_scope": "fresh model object, OS caches not purged",
                "mlx_peak_bytes": mx.get_peak_memory(),
                "process_max_rss_bytes": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
                "identity": identity,
                "offline": True,
            }
        )
        (OUT / "measurements.json").write_text(json.dumps(measurements, indent=2) + "\n")
        del model, tokenizer
        gc.collect()
        mx.clear_cache()
    (OUT / "inference-completion.json").write_text(
        json.dumps(
            {
                "complete": True,
                "offline": True,
                "protocol_sha256": hashlib.sha256((OUT / "protocol.json").read_bytes()).hexdigest(),
                "outputs": {
                    str(p): hashlib.sha256(p.read_bytes()).hexdigest()
                    for p in (OUT / "outputs").glob("*.jsonl")
                },
            },
            indent=2,
        )
        + "\n"
    )


if __name__ == "__main__":
    main()
