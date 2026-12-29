from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

pytest.importorskip("mlx.core")

from tests.test_patterns import compile_source
from yaradec.scratch_model import (
    ScratchConditionModel,
    ScratchModelError,
    ScratchProposal,
    resolved_instruction_evidence,
    substitute_slots,
)


def test_numeric_operand_identity_is_preserved_in_evidence_and_target() -> None:
    condition = "uint8(0) == 7 and uint16(0) + 1 == 8"
    compiled = compile_source(f"rule Identity {{ condition: {condition} }}")

    evidence, target, _ = resolved_instruction_evidence(compiled, condition)

    assert evidence.count(b"value=<N0>") == 2
    assert target == b"uint8(<N0>) == <N1> and uint16(<N0>) + <N2> == <N3>"


def test_literal_one_marker_disambiguates_any_from_numeric_of() -> None:
    strings = 'strings: $a = "a" $b = "b" $c = "c"'
    any_compiled = compile_source(f"rule Any {{ {strings} condition: 1 of ($a, $b, $c) }}")
    two_compiled = compile_source(f"rule Two {{ {strings} condition: 2 of ($a, $b, $c) }}")

    any_evidence, _, _ = resolved_instruction_evidence(any_compiled, "any of ($a, $b, $c)")
    two_evidence, _, _ = resolved_instruction_evidence(two_compiled, "2 of ($a, $b, $c)")

    assert b"value=<N0> slot_new literal_one" in any_evidence
    assert b"literal_one" not in two_evidence


def test_slot_substitution_rejects_unresolved_model_output() -> None:
    with pytest.raises(ValueError, match="unresolved operand slot"):
        substitute_slots(b"uint8(<N0>) == <N1>", {"<N0>": "0"})


def test_runtime_encodes_evidence_lexemes_before_encoder() -> None:
    import mlx.core as mx
    import numpy as np

    from yaradec.scratch_model import EOS
    from yaradec.training.input_tokens import LEXEME_INPUT, encode_evidence
    from yaradec.training.target_tokens import LEXEME_TARGET

    captured = {}

    class FakeModel:
        def eval(self):
            pass

        def encode(self, source, lengths):
            captured["source"] = np.asarray(source)[0, : int(lengths[0].item())].tolist()
            return mx.zeros((1, 1, 1)), mx.zeros((1, 1, 1, 1))

        def decode(self, *args):
            logits = np.full((1, 1, 259), -10, dtype=np.float32)
            logits[0, 0, EOS] = 10
            return mx.array(logits)

    model = ScratchConditionModel.__new__(ScratchConditionModel)
    model.training = {
        "target_tokenization": LEXEME_TARGET,
        "input_tokenization": LEXEME_INPUT,
        "max_input_bytes": 2048,
        "max_target_bytes": 64,
    }
    model.model = FakeModel()
    evidence = b"0 OP_UINT8\n1 OP_INT_EQ\n"
    assert model._templates(evidence, 1) == [b""]
    assert captured["source"] == [*encode_evidence(evidence, LEXEME_INPUT), EOS]


def test_compact_candidates_restore_slots_and_enforce_decoded_limit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from yaradec.training.target_tokens import LEXEME_TARGET, encode_target

    condition = "uint8(0) + uint16(2) == 17"
    compiled = compile_source(f"rule Compact {{ condition: {condition} }}")
    _, template, _ = resolved_instruction_evidence(compiled, condition)
    model = ScratchConditionModel.__new__(ScratchConditionModel)
    model.training = {
        "target_tokenization": LEXEME_TARGET,
        "max_decoded_condition_bytes": len(condition),
    }
    monkeypatch.setattr(
        model, "_templates", lambda *_args: [encode_target(template, LEXEME_TARGET)]
    )
    assert model.predict_candidates(compiled) == [condition]
    model.training["max_decoded_condition_bytes"] = len(condition) - 1
    with pytest.raises(ScratchModelError, match="no valid bounded candidates"):
        model.predict_candidates(compiled)


def test_verified_beam_fallback_accepts_only_bytecode_identical_candidate(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    model = ScratchConditionModel.__new__(ScratchConditionModel)

    def proposal(condition: str, rank: int, tried: int) -> ScratchProposal:
        accepted = condition == "filesize < 7"
        return ScratchProposal(
            condition=condition,
            candidate_source=f"rule Example {{ condition: {condition} }}",
            candidate_compiled=True,
            condition_code_identical=accepted,
            compile_error=None,
            bundle_name="test",
            parameters=1,
            candidate_rank=rank,
            candidates_tried=tried,
        )

    monkeypatch.setattr(model, "predict", lambda _compiled: "filesize > 7")
    monkeypatch.setattr(
        model,
        "predict_candidates",
        lambda _compiled, *, beam_width: ["filesize > 7", "filesize < 7"],
    )
    monkeypatch.setattr(
        model,
        "verify",
        lambda _compiled, condition, candidate_rank=1, candidates_tried=1: proposal(
            condition, candidate_rank, candidates_tried
        ),
    )

    result = model.propose(b"compiled", beam_width=8)

    assert result.accepted
    assert result.condition == "filesize < 7"
    assert result.candidate_rank == 2
    assert result.candidates_tried == 2


def test_condition_inference_rejects_multiple_rules_before_decoding() -> None:
    compiled = compile_source("rule First { condition: true } rule Second { condition: true }")
    model = ScratchConditionModel.__new__(ScratchConditionModel)

    with pytest.raises(ScratchModelError, match="requires one rule"):
        model.predict_candidates(compiled)


def test_condition_inference_enforces_configured_input_limit() -> None:
    model = ScratchConditionModel.__new__(ScratchConditionModel)
    model.training = {"max_input_bytes": 4, "max_target_bytes": 4}

    with pytest.raises(ScratchModelError, match="input exceeds"):
        model._templates(b"four", beam_width=1)


def test_bundle_loader_rejects_tampered_config(tmp_path: Path) -> None:
    config = b'{"model": {}, "training": {}}'
    weights = b"not-real-weights"
    (tmp_path / "config.json").write_bytes(config)
    (tmp_path / "model.safetensors").write_bytes(weights)
    manifest = {
        "schema": "yaradec.scratch-condition-model/v1",
        "name": "tamper-test",
        "parameters": 1,
        "files": {
            "config.json": hashlib.sha256(config).hexdigest(),
            "model.safetensors": hashlib.sha256(weights).hexdigest(),
        },
        "validation": {"exact": 1, "total": 1},
        "test": {"exact": 1, "total": 1},
    }
    (tmp_path / "manifest.json").write_text(json.dumps(manifest))
    (tmp_path / "config.json").write_text("{}")

    with pytest.raises(ScratchModelError, match="hash mismatch: config.json"):
        ScratchConditionModel(tmp_path)


@pytest.mark.parametrize("metrics", [{}, {"exact": 0, "total": 0}, {"exact": True, "total": True}])
def test_bundle_loader_rejects_empty_evaluation_evidence(
    tmp_path: Path, metrics: dict[str, object]
) -> None:
    config = b'{"model": {}, "training": {}}'
    weights = b"not-real-weights"
    (tmp_path / "config.json").write_bytes(config)
    (tmp_path / "model.safetensors").write_bytes(weights)
    manifest = {
        "schema": "yaradec.scratch-condition-model/v1",
        "files": {
            "config.json": hashlib.sha256(config).hexdigest(),
            "model.safetensors": hashlib.sha256(weights).hexdigest(),
        },
        "validation": metrics,
        "test": metrics,
    }
    (tmp_path / "manifest.json").write_text(json.dumps(manifest))
    with pytest.raises(ScratchModelError, match="lacks exact validation evidence"):
        ScratchConditionModel(tmp_path)


def test_beam_stops_when_completed_candidates_dominate_all_remaining_prefixes() -> None:
    import math

    import mlx.core as mx

    from yaradec.scratch_model import EOS, VOCABULARY_SIZE

    class PredictableModel:
        calls = 0

        def eval(self) -> None:
            pass

        def encode(self, *args: object) -> tuple[mx.array, mx.array]:
            return mx.zeros((1, 1, 1)), mx.zeros((1, 1, 1, 1))

        def decode(self, target: mx.array, *args: object) -> mx.array:
            self.calls += 1
            probabilities = (0.6, 0.3) if self.calls == 1 else (0.1, 0.9)
            logits = [-1e9] * VOCABULARY_SIZE
            logits[ord("a") if self.calls == 1 else ord("b")] = math.log(probabilities[0])
            logits[EOS] = math.log(probabilities[1])
            return mx.broadcast_to(
                mx.array(logits), (target.shape[0], target.shape[1], len(logits))
            )

    model = ScratchConditionModel.__new__(ScratchConditionModel)
    model.training = {"max_input_bytes": 64, "max_target_bytes": 192}
    predictable = PredictableModel()
    model.model = predictable
    assert model._templates(b"facts", beam_width=2) == [b"a", b""]
    assert predictable.calls == 2
