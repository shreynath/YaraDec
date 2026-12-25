from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from yaradec.reconstruction.mlx_local import (
    MAX_MESSAGES,
    MAX_PROMPT_BYTES,
    MLXLocalError,
    inspect_local_model,
    validate_messages,
)


def test_inspect_local_model_records_pinned_identity(tmp_path: Path) -> None:
    model = tmp_path / "model"
    adapter = tmp_path / "adapter"
    model.mkdir()
    adapter.mkdir()
    weights = b"base-weights"
    adapter_weights = b"specialized-adapter"
    (model / "config.json").write_text(
        json.dumps(
            {
                "architectures": ["Qwen2ForCausalLM"],
                "quantization": {"bits": 4, "group_size": 64},
            }
        )
    )
    (model / "model.safetensors").write_bytes(weights)
    (adapter / "adapter_config.json").write_text(json.dumps({"rank": 8}))
    (adapter / "adapters.safetensors").write_bytes(adapter_weights)

    result = inspect_local_model(model, adapter)

    assert result["local_only"] is True
    assert result["base_revision"] == "b3252a2f97102b1fb1571fec2c9b27219a8536be"
    assert result["model_weights_sha256"] == hashlib.sha256(weights).hexdigest()
    assert result["adapter_sha256"] == hashlib.sha256(adapter_weights).hexdigest()


def test_inspect_local_model_fails_closed_for_incomplete_package(tmp_path: Path) -> None:
    model = tmp_path / "model"
    adapter = tmp_path / "adapter"
    model.mkdir()
    adapter.mkdir()

    with pytest.raises(MLXLocalError, match="missing local model artifact"):
        inspect_local_model(model, adapter)


@pytest.mark.parametrize(
    "messages",
    [
        [],
        [{"role": "user", "content": "x"}] * (MAX_MESSAGES + 1),
        [{"role": "tool", "content": "x"}],
        [{"role": "user", "content": "x", "extra": "not allowed"}],
    ],
)
def test_validate_messages_rejects_unbounded_or_invalid_input(
    messages: list[dict[str, str]],
) -> None:
    with pytest.raises(MLXLocalError):
        validate_messages(messages)


def test_validate_messages_rejects_prompt_byte_limit() -> None:
    with pytest.raises(MLXLocalError, match="exceeds"):
        validate_messages([{"role": "user", "content": "x" * (MAX_PROMPT_BYTES + 1)}])
