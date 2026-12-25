"""Offline inference against a frozen protocol; no scoring or model selection."""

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

from yaradec.reconstruction.constrained import OUTPUTS, constrain  # noqa: E402

ROOT = Path("build/phase23/model")


def main():
    protocol = json.loads((ROOT / "protocol.json").read_text())
    for path, digest in protocol["source_sha256"].items():
        assert hashlib.sha256(Path(path).read_bytes()).hexdigest() == digest
        frozen = ROOT / "frozen-code" / path
        frozen.parent.mkdir(parents=True, exist_ok=True)
        frozen.write_bytes(Path(path).read_bytes())
    for path, digest in protocol["model_identity"].items():
        assert hashlib.sha256(Path(path).read_bytes()).hexdigest() == digest
    for split in protocol["splits"].values():
        assert hashlib.sha256(Path(split["path"]).read_bytes()).hexdigest() == split["sha256"]
    mx.set_memory_limit(6 * 1024**3)
    mx.set_cache_limit(512 * 1024**2)
    for name in ("base", "adapter"):
        model, tokenizer = load(
            "build/phase16/model/base/Qwen2.5-Coder-1.5B-Instruct-4bit",
            adapter_path="build/phase16/model/YaraDec-IR-1.5B-v0.1/selected"
            if name == "adapter"
            else None,
        )
        for mode in ("raw", "constrained"):
            for split, descriptor in protocol["splits"].items():
                directory = ROOT / "outputs" / split
                directory.mkdir(parents=True, exist_ok=True)
                path = directory / (name + "-" + mode + ".jsonl")
                with path.open("x") as stream:
                    for line in Path(descriptor["path"]).read_text().splitlines():
                        row = json.loads(line)
                        prompt = tokenizer.apply_chat_template(
                            row["messages"], tokenize=False, add_generation_prompt=True
                        )
                        tokens = tokenizer.encode(prompt, add_special_tokens=False)
                        trie = constrain(tokenizer, tokens) if mode == "constrained" else None
                        start = time.monotonic()
                        answer = ""
                        generated = []
                        for last in stream_generate(
                            model,
                            tokenizer,
                            prompt=mx.array(tokens),
                            max_tokens=protocol[mode + "_max_tokens"],
                            sampler=make_sampler(temp=0),
                            logits_processors=[trie] if trie else None,
                        ):
                            answer += last.text
                            generated.append(last.token)
                        valid_path = (
                            trie.accepts(generated) and last.finish_reason == "stop"
                            if trie
                            else None
                        )
                        if trie:
                            assert valid_path and answer in OUTPUTS
                        result = {
                            "id": row["id"],
                            "method": name + "-" + mode,
                            "output": answer,
                            "generated_tokens": generated,
                            "finish_reason": last.finish_reason,
                            "constrained_path_valid": valid_path,
                            "mask_calls": trie.steps if trie else 0,
                            "prompt_sha256": hashlib.sha256(prompt.encode()).hexdigest(),
                            "seconds": time.monotonic() - start,
                        }
                        stream.write(json.dumps(result) + "\n")
                        stream.flush()
                        print(name, mode, split, row["id"], last.finish_reason, flush=True)
        del model
        mx.clear_cache()
    (ROOT / "inference-completion.json").write_text(
        json.dumps(
            {
                "status": "COMPLETE",
                "offline": True,
                "no_training": True,
                "protocol_sha256": hashlib.sha256(
                    (ROOT / "protocol.json").read_bytes()
                ).hexdigest(),
                "mlx_peak_bytes": mx.get_peak_memory(),
                "outputs": {
                    str(p): hashlib.sha256(p.read_bytes()).hexdigest()
                    for p in (ROOT / "outputs").rglob("*.jsonl")
                },
            },
            indent=2,
        )
        + "\n"
    )


if __name__ == "__main__":
    main()
