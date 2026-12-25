"""Optional offline-only MLX inference for the YaraDec-IR adapter."""

from __future__ import annotations

import hashlib
import json
import os
import resource
import signal
import sys
import time
from pathlib import Path
from typing import Any

from yaradec.errors import YaraDecError

MAX_PROMPT_BYTES = 128 * 1024
MAX_MESSAGES = 8


class MLXLocalError(YaraDecError):
    """The optional local MLX model could not produce a bounded result."""


def file_digest(path: Path) -> str:
    value = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            value.update(block)
    return value.hexdigest()


def inspect_local_model(model_path: Path, adapter_path: Path) -> dict[str, Any]:
    model = model_path.resolve(strict=True)
    adapter = adapter_path.resolve(strict=True)
    config_path = model / "config.json"
    weights_path = model / "model.safetensors"
    adapter_config_path = adapter / "adapter_config.json"
    adapter_weights_path = adapter / "adapters.safetensors"
    for path in (config_path, weights_path, adapter_config_path, adapter_weights_path):
        if not path.is_file():
            raise MLXLocalError(f"missing local model artifact: {path}")
    config = json.loads(config_path.read_text())
    adapter_config = json.loads(adapter_config_path.read_text())
    return {
        "schema": "yaradec.local-mlx-model/v1",
        "name": "YaraDec-IR-1.5B-v0.1",
        "base_model": "mlx-community/Qwen2.5-Coder-1.5B-Instruct-4bit",
        "base_revision": "b3252a2f97102b1fb1571fec2c9b27219a8536be",
        "license": "Apache-2.0",
        "model_path": str(model),
        "model_weights_sha256": file_digest(weights_path),
        "adapter_path": str(adapter),
        "adapter_sha256": file_digest(adapter_weights_path),
        "architecture": config.get("architectures"),
        "quantization": config.get("quantization"),
        "adapter_config": adapter_config,
        "local_only": True,
    }


def generate_json(
    messages: list[dict[str, str]],
    *,
    model_path: Path,
    adapter_path: Path,
    max_tokens: int = 160,
    timeout_seconds: int = 120,
    memory_mb: int = 8192,
) -> dict[str, Any]:
    if not 1 <= max_tokens <= 512:
        raise MLXLocalError("max_tokens must be between 1 and 512")
    if not 1 <= timeout_seconds <= 600:
        raise MLXLocalError("timeout_seconds must be between 1 and 600")
    if not 1024 <= memory_mb <= 16384:
        raise MLXLocalError("memory_mb must be between 1024 and 16384")
    checked = validate_messages(messages)
    identity = inspect_local_model(model_path, adapter_path)
    os.environ["HF_HUB_OFFLINE"] = "1"
    os.environ["TRANSFORMERS_OFFLINE"] = "1"
    try:
        import mlx.core as mx  # type: ignore[import-not-found]
        from mlx_lm import generate, load  # type: ignore[import-not-found]
        from mlx_lm.sample_utils import make_sampler  # type: ignore[import-not-found]
    except ImportError as exc:
        raise MLXLocalError(
            "MLX-LM is optional; run this command in the isolated local MLX environment"
        ) from exc

    mx.set_memory_limit(memory_mb * 1024 * 1024)
    mx.reset_peak_memory()
    load_started = time.perf_counter()
    model, tokenizer = load(
        identity["model_path"],
        adapter_path=identity["adapter_path"],
    )
    load_seconds = time.perf_counter() - load_started
    prompt = tokenizer.apply_chat_template(
        checked,
        add_generation_prompt=True,
        tokenize=False,
    )
    prompt_bytes = prompt.encode()
    if len(prompt_bytes) > MAX_PROMPT_BYTES:
        raise MLXLocalError(f"rendered prompt exceeds {MAX_PROMPT_BYTES} bytes")
    sampler = make_sampler(temp=0.0)

    def timed_out(_signum: int, _frame: object) -> None:
        raise MLXLocalError("local MLX inference timed out")

    previous = signal.signal(signal.SIGALRM, timed_out)
    signal.setitimer(signal.ITIMER_REAL, timeout_seconds)
    started = time.perf_counter()
    try:
        text = generate(
            model,
            tokenizer,
            prompt=prompt,
            max_tokens=max_tokens,
            sampler=sampler,
            verbose=False,
        ).strip()
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)
    inference_seconds = time.perf_counter() - started
    try:
        candidate = json.loads(text)
    except json.JSONDecodeError:
        candidate = None
    schema_valid = isinstance(candidate, dict)
    output_tokens = len(tokenizer.encode(text))
    return {
        "schema": "yaradec.local-mlx-generation/v1",
        "model": identity,
        "prompt_schema": "bounded-chat-json/v1",
        "generation": {
            "temperature": 0.0,
            "max_tokens": max_tokens,
            "timeout_seconds": timeout_seconds,
            "memory_limit_mb": memory_mb,
        },
        "prompt_sha256": hashlib.sha256(prompt_bytes).hexdigest(),
        "prompt_tokens": len(tokenizer.encode(prompt)),
        "candidate_count": 1,
        "candidate_text": text,
        "candidate": candidate,
        "candidate_sha256": hashlib.sha256(text.encode()).hexdigest(),
        "schema_valid": schema_valid,
        "accepted": False,
        "acceptance_reason": "semantic validation is required by the calling workflow",
        "load_seconds": load_seconds,
        "inference_seconds": inference_seconds,
        "output_tokens": output_tokens,
        "tokens_per_second": output_tokens / inference_seconds if inference_seconds else 0.0,
        "mlx_peak_memory_bytes": mx.get_peak_memory(),
        "process_peak_rss_bytes": peak_rss_bytes(),
        "network_used": False,
    }


def validate_messages(messages: list[dict[str, str]]) -> list[dict[str, str]]:
    if not 1 <= len(messages) <= MAX_MESSAGES:
        raise MLXLocalError(f"messages must contain between 1 and {MAX_MESSAGES} items")
    checked: list[dict[str, str]] = []
    total = 0
    for message in messages:
        if set(message) != {"role", "content"}:
            raise MLXLocalError("each message must contain only role and content")
        role, content = message["role"], message["content"]
        if role not in {"system", "user", "assistant"} or not isinstance(content, str):
            raise MLXLocalError("message role or content is invalid")
        total += len(content.encode())
        checked.append({"role": role, "content": content})
    if total > MAX_PROMPT_BYTES:
        raise MLXLocalError(f"message content exceeds {MAX_PROMPT_BYTES} bytes")
    return checked


def peak_rss_bytes() -> int:
    value = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return int(value if sys.platform == "darwin" else value * 1024)
