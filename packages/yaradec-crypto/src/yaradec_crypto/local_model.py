"""Opt-in offline model proposals, always checked by deterministic public-fact rules."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .assistant import messages, validate_proposal
from .core import CryptoError


def explain(request: dict[str, Any], *, model_directory: Path) -> dict[str, Any]:
    # Validate/redact before importing or loading the optional runtime.
    prompt_messages = messages(request)
    if not model_directory.is_dir() or not (model_directory / "config.json").is_file():
        raise CryptoError("LOCAL_MODEL_DIRECTORY_REQUIRED")
    import os

    os.environ["HF_HUB_OFFLINE"] = "1"
    os.environ["TRANSFORMERS_OFFLINE"] = "1"
    import mlx.core as mx  # type: ignore[import-not-found]
    from mlx_lm import load, stream_generate  # type: ignore[import-not-found]
    from mlx_lm.sample_utils import make_sampler  # type: ignore[import-not-found]

    mx.set_memory_limit(10 * 1024**3)
    mx.set_cache_limit(256 * 1024**2)
    model, tokenizer = load(str(model_directory.resolve()))
    prompt = tokenizer.apply_chat_template(
        prompt_messages, tokenize=False, add_generation_prompt=True
    )
    text = ""
    for part in stream_generate(
        model, tokenizer, prompt=prompt, max_tokens=192, sampler=make_sampler(temp=0)
    ):
        text += part.text
    # Raw prose is not trusted, logged, executed or returned as a verified explanation.
    result = validate_proposal(request, text)
    result["offline"] = True
    result["decryption_performed"] = False
    return result
