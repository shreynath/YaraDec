from __future__ import annotations

import hashlib
import json
import math
from types import SimpleNamespace

import pytest

from yaradec.training.decoding_constraints import (
    INPUT_OPERATORS,
    constraint_manifest,
    output_token_bias,
    validate_target_coverage,
)
from yaradec.training.input_tokens import LEXEME_INPUT, encode_evidence
from yaradec.training.target_tokens import LEXEME_TARGET, encode_target


def training() -> dict:
    return dict(
        input_tokenization=LEXEME_INPUT,
        target_tokenization=LEXEME_TARGET,
        decoding_constraints=INPUT_OPERATORS,
        max_input_bytes=2048,
        max_target_bytes=8,
    )


def test_constraint_is_source_only_and_keeps_fallback_and_control_tokens() -> None:
    config = training()
    evidence = encode_evidence(b"0 OP_UINT8\n1 OP_INT_ADD\n2 OP_INT_GE\n", LEXEME_INPUT)
    bias = output_token_bias(evidence, config)
    for spelling in [b"uint8", b" + ", b" >= "]:
        assert bias[encode_target(spelling, LEXEME_TARGET)[0]] == 0
    for spelling in [b"uint16", b" << ", b" == "]:
        assert math.isinf(bias[encode_target(spelling, LEXEME_TARGET)[0]])
    assert all(bias[token] == 0 for token in [ord("+"), 256, 257, 258])
    assert output_token_bias(b"arbitrary byte input", {}) is None
    assert constraint_manifest(config)["mode"] == INPUT_OPERATORS
    with pytest.raises(ValueError, match="aligned"):
        output_token_bias(evidence, {"decoding_constraints": INPUT_OPERATORS})
    with pytest.raises(ValueError, match="unsupported"):
        constraint_manifest({"decoding_constraints": "unknown"})
    validate_target_coverage(
        evidence, encode_target(b"uint8(<N0>) + <N1> >= <N2>", LEXEME_TARGET), config
    )
    with pytest.raises(ValueError, match="absent"):
        validate_target_coverage(
            evidence, encode_target(b"uint8(<N0>) == <N1>", LEXEME_TARGET), config
        )


def test_training_greedy_and_runtime_beam_share_operator_guidance() -> None:
    mx = pytest.importorskip("mlx.core")
    import numpy as np
    from scripts.train_scratch_raw_to_yara import greedy_generate

    from yaradec.scratch_model import EOS, ScratchConditionModel

    allowed = encode_target(b" + ", LEXEME_TARGET)[0]
    forbidden = encode_target(b" << ", LEXEME_TARGET)[0]

    class Model:
        def eval(self):
            pass

        def encode(self, source, lengths):
            return mx.zeros((1, 1, 1)), mx.zeros((1, 1, 1, 1))

        def decode(self, target, *args):
            logits = np.full((target.shape[0], target.shape[1], 259), -30, dtype=np.float32)
            if target.shape[1] == 1:
                logits[:, -1, forbidden] = 10
                logits[:, -1, allowed] = 9
                logits[:, -1, EOS] = -10
            else:
                logits[:, -1, EOS] = 10
            return mx.array(logits)

    raw = b"0 OP_INT_ADD\n"
    config = training()
    example = SimpleNamespace(model_input=encode_evidence(raw, LEXEME_INPUT))
    model = Model()
    assert greedy_generate(model, example, config) == bytes([allowed])
    runtime = ScratchConditionModel.__new__(ScratchConditionModel)
    runtime.training, runtime.model = config, model
    assert runtime._templates(raw, 1) == [bytes([allowed])]
    candidates = runtime._templates(raw, 2)
    assert bytes([allowed]) in candidates
    assert all(forbidden not in candidate for candidate in candidates)
    # The default path keeps its previous behavior, even for this wrong proposal.
    runtime.training = {k: v for k, v in config.items() if k != "decoding_constraints"}
    assert runtime._templates(raw, 1) == [bytes([forbidden])]


def test_bundle_rejects_missing_constraint_fingerprint(tmp_path) -> None:
    pytest.importorskip("mlx.core")
    from yaradec.scratch_model import ScratchConditionModel, ScratchModelError

    (tmp_path / "config.json").write_text(json.dumps({"model": {}, "training": training()}))
    (tmp_path / "model.safetensors").write_bytes(b"not reached")
    manifest = {
        "schema": "yaradec.scratch-condition-model/v1",
        "files": {
            name: hashlib.sha256((tmp_path / name).read_bytes()).hexdigest()
            for name in ("config.json", "model.safetensors")
        },
        "validation": {"exact": 1, "total": 1},
        "test": {"exact": 1, "total": 1},
    }
    (tmp_path / "manifest.json").write_text(json.dumps(manifest))
    with pytest.raises(ScratchModelError, match="decoding constraints mismatch"):
        ScratchConditionModel(tmp_path)
