"""Optional source-only vocabulary guidance for bounded model decoding."""

from __future__ import annotations

import hashlib
import json

from yaradec.training.input_tokens import INPUT_LEXEMES, LEXEME_INPUT, OPCODE_SPELLINGS
from yaradec.training.target_tokens import LEXEME_TARGET

INPUT_OPERATORS = "input-operators-v1"
OPERATOR_TOKENS = {
    token: spelling.decode()
    for token, spelling in INPUT_LEXEMES.items()
    if spelling.decode() in OPCODE_SPELLINGS
}


def constraint_manifest(training: dict) -> dict:
    mode = training.get("decoding_constraints", "none")
    if mode == "none":
        return {"mode": mode}
    if mode != INPUT_OPERATORS:
        raise ValueError(f"unsupported decoding constraints: {mode}")
    if not (
        training.get("input_tokenization") == LEXEME_INPUT
        and training.get("target_tokenization") == LEXEME_TARGET
    ):
        raise ValueError("input operator constraints require aligned input and target lexemes")
    table = {str(token): opcode for token, opcode in OPERATOR_TOKENS.items()}
    return {
        "mode": mode,
        "operators": table,
        "sha256": hashlib.sha256(
            json.dumps(table, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest(),
    }


def output_token_bias(evidence: bytes, training: dict, vocabulary_size: int = 259) -> list | None:
    """Suppress whole operator tokens absent from encoded input, without reading targets.

    This guides search only. It does not arrange operators, recover source, or
    establish equivalence. ASCII fallback remains possible; verification is still
    required for every proposal.
    """
    if constraint_manifest(training)["mode"] == "none":
        return None
    present = set(evidence)
    return [
        float("-inf") if token in OPERATOR_TOKENS and token not in present else 0.0
        for token in range(vocabulary_size)
    ]


def validate_target_coverage(evidence: bytes, target: bytes, training: dict) -> None:
    if constraint_manifest(training)["mode"] != "none":
        missing = (set(target) & OPERATOR_TOKENS.keys()) - set(evidence)
        if missing:
            raise ValueError(f"target operators absent from compiler evidence: {sorted(missing)}")
