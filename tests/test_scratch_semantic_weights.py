from __future__ import annotations

import numpy as np
import pytest

pytest.importorskip("mlx.core")

from scripts.train_scratch_raw_to_yara import Example, training_token_weights

from yaradec.training.target_tokens import LEXEME_TARGET, encode_target, token_category


def example(target: bytes, split: str = "train") -> Example:
    return Example("fixture", "read", split, split, b"evidence", target, b"condition", {})


def test_semantic_weights_focus_read_choices_without_using_validation_counts() -> None:
    target = encode_target(b"uint8(<N0>) == <N1>", LEXEME_TARGET)
    examples = [example(target), example(bytes([target[0]]) * 10000, "valid")]
    config = {
        "token_weighting": "inverse_sqrt",
        "target_tokenization": LEXEME_TARGET,
        "max_token_weight": 4,
        "token_category_multipliers": {"read_function": 3, "comparison": 3},
    }
    weighted, report = training_token_weights(examples, [0], config)
    baseline, _ = training_token_weights(
        examples, [0], {**config, "token_category_multipliers": {}}
    )
    isolated, _ = training_token_weights(examples[:1], [0], config)
    assert np.array_equal(np.asarray(weighted), np.asarray(isolated))
    assert float(weighted[target[0]] / weighted[ord("(")]) > float(
        baseline[target[0]] / baseline[ord("(")]
    )
    assert np.isfinite(np.asarray(weighted)).all()
    assert report["category_multipliers"] == config["token_category_multipliers"]
    assert token_category(target[0]) == "read_function"


@pytest.mark.parametrize(
    "multipliers", [{"typo": 2}, {"comparison": float("nan")}, {"comparison": 9}]
)
def test_invalid_semantic_weights_are_rejected(multipliers: dict[str, float]) -> None:
    with pytest.raises(ValueError):
        training_token_weights(
            [example(b"x")],
            [0],
            {
                "token_weighting": "inverse_sqrt",
                "target_tokenization": LEXEME_TARGET,
                "token_category_multipliers": multipliers,
            },
        )
