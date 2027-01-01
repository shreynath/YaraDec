from __future__ import annotations

import hashlib
import json
import math
from types import SimpleNamespace

import pytest

from yaradec.training.decoding_constraints import (
    INPUT_EVIDENCE_FALLBACK,
    INPUT_OPERATORS,
    INPUT_OPERATORS_AND_SLOTS,
    INPUT_ORDERED_COUNTS,
    INPUT_ORDERED_SLOTS,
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


def test_slot_budgets_follow_input_multiplicity_and_keep_old_mode_unchanged() -> None:
    from collections import Counter

    config = {**training(), "decoding_constraints": INPUT_OPERATORS_AND_SLOTS}
    evidence = encode_evidence(b"<N0> <N1> <N1> <N2>", LEXEME_INPUT)
    n0, n1, n2, n3 = [encode_target(f"<N{i}>".encode(), LEXEME_TARGET)[0] for i in range(4)]
    assert output_token_bias(evidence, config, prefix=[n0, n1])[n1] == 0
    exhausted = output_token_bias(evidence, config, prefix=[n0, n1, n1])
    assert math.isinf(exhausted[n0]) and math.isinf(exhausted[n1]) and math.isinf(exhausted[n3])
    assert exhausted[n2] == 0
    assert output_token_bias(evidence, training(), prefix=[n0, n1, n1])[n1] == 0
    validate_target_coverage(evidence, bytes([n0, n1, n1, n2]), config)
    with pytest.raises(ValueError, match="operand use exceeds"):
        validate_target_coverage(evidence, bytes([n0, n1, n1, n1]), config)
    # Independent prefixes have independent budgets.
    first = output_token_bias(evidence, config, prefix=[n0])
    second = output_token_bias(evidence, config, prefix=[n1])
    assert math.isinf(first[n0]) and second[n0] == 0
    assert Counter(evidence)[n1] == 2


def test_runtime_beams_and_training_monitor_respect_per_prefix_slot_counts() -> None:
    mx = pytest.importorskip("mlx.core")
    from collections import Counter

    import numpy as np
    from scripts.train_scratch_raw_to_yara import greedy_generate

    from yaradec.scratch_model import EOS, ScratchConditionModel

    config = {**training(), "decoding_constraints": INPUT_OPERATORS_AND_SLOTS}
    n0, n1 = [encode_target(f"<N{i}>".encode(), LEXEME_TARGET)[0] for i in range(2)]

    class Model:
        def eval(self):
            pass

        def encode(self, source, lengths):
            return mx.zeros((1, 1, 1)), mx.zeros((1, 1, 1, 1))

        def decode(self, target, *args):
            logits = np.full((target.shape[0], target.shape[1], 259), -40, dtype=np.float32)
            logits[:, -1, n0] = 10
            logits[:, -1, n1] = 9
            logits[:, -1, EOS] = 0
            return mx.array(logits)

    raw = b"<N0> <N1> <N1>"
    evidence = encode_evidence(raw, LEXEME_INPUT)
    model = Model()
    expected = bytes([n0, n1, n1])
    assert greedy_generate(model, SimpleNamespace(model_input=evidence), config) == expected
    runtime = ScratchConditionModel.__new__(ScratchConditionModel)
    runtime.training, runtime.model = config, model
    assert runtime._templates(raw, 1) == [expected]
    candidates = runtime._templates(raw, 3)
    assert expected in candidates
    for candidate in candidates:
        used = Counter(candidate)
        assert used[n0] <= 1 and used[n1] <= 2


def test_numeric_order_blocks_late_reuse_and_allows_skipped_control_slots() -> None:
    config = {**training(), "decoding_constraints": INPUT_ORDERED_SLOTS}
    n0, n1, n2, n3 = [encode_target(f"<N{i}>".encode(), LEXEME_TARGET)[0] for i in range(4)]
    evidence = bytes([n3, n0, n1, n1, n2])
    validate_target_coverage(evidence, bytes([n0, n1, n1, n2]), config)
    # The initial control value can be omitted; consuming n2 cannot later reuse n1.
    bias = output_token_bias(evidence, config, prefix=[n0, n1, n2])
    assert all(math.isinf(bias[t]) for t in (n0, n1, n2, n3))
    before = output_token_bias(evidence, config, prefix=[n0, n1])
    assert before[n1] == before[n2] == 0
    assert math.isinf(before[n3])
    with pytest.raises(ValueError, match="numeric operand order"):
        validate_target_coverage(evidence, bytes([n0, n1, n2, n1]), config)
    # Count-only mode intentionally allows this order; keep its behavior unchanged.
    validate_target_coverage(
        evidence,
        bytes([n0, n1, n2, n1]),
        {**training(), "decoding_constraints": INPUT_OPERATORS_AND_SLOTS},
    )


def test_strict_operator_budgets_and_primary_policy_separation() -> None:
    evidence = encode_evidence(b"OP_INT_EQ OP_INT_GE <N0> <N1>", LEXEME_INPUT)
    eq = encode_target(b" == ", LEXEME_TARGET)[0]
    ge = encode_target(b" >= ", LEXEME_TARGET)[0]
    strict = {**training(), "decoding_constraints": INPUT_ORDERED_COUNTS}
    bias = output_token_bias(evidence, strict, prefix=[eq])
    assert math.isinf(bias[eq]) and bias[ge] == 0
    fallback = {**training(), "decoding_constraints": INPUT_EVIDENCE_FALLBACK}
    assert output_token_bias(evidence, fallback, prefix=[eq])[eq] == 0
    assert constraint_manifest(fallback)["maximum_decoding_passes"] == 2
    with pytest.raises(ValueError, match="operator use exceeds"):
        validate_target_coverage(evidence, bytes([eq, eq]), fallback)


@pytest.mark.parametrize("primary_ok,fallback_ok", [(True, False), (False, True), (False, False)])
def test_verified_primary_is_preserved_and_fallback_counts_are_bounded(
    monkeypatch, primary_ok, fallback_ok
) -> None:
    pytest.importorskip("mlx.core")
    from yaradec.scratch_model import ScratchConditionModel, ScratchProposal

    seen = []

    def once(self, compiled, *, beam_width):
        mode = self.training["decoding_constraints"]
        seen.append(mode)
        ok = primary_ok if mode == INPUT_EVIDENCE_FALLBACK else fallback_ok
        return ScratchProposal(
            condition="candidate",
            candidate_source="source",
            candidate_compiled=True,
            condition_code_identical=ok,
            compile_error=None,
            bundle_name="test",
            parameters=1,
            candidate_rank=2,
            candidates_tried=3,
        )

    monkeypatch.setattr(ScratchConditionModel, "_propose_once", once)
    model = ScratchConditionModel.__new__(ScratchConditionModel)
    model.training = {**training(), "decoding_constraints": INPUT_EVIDENCE_FALLBACK}
    result = model.propose(b"compiled", beam_width=8)
    assert result.accepted is (primary_ok or fallback_ok)
    assert result.candidates_tried == (3 if primary_ok else 6)
    assert result.candidate_rank == (2 if primary_ok else 5)
    assert seen == (
        [INPUT_EVIDENCE_FALLBACK] if primary_ok else [INPUT_EVIDENCE_FALLBACK, INPUT_ORDERED_COUNTS]
    )
    assert model.training["decoding_constraints"] == INPUT_EVIDENCE_FALLBACK
