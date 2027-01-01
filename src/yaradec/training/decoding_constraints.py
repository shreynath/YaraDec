"""Optional source-only vocabulary guidance for bounded model decoding."""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from collections.abc import Iterable

from yaradec.training.input_tokens import INPUT_LEXEMES, LEXEME_INPUT, OPCODE_SPELLINGS
from yaradec.training.target_tokens import LEXEME_TARGET

INPUT_OPERATORS = "input-operators-v1"
INPUT_OPERATORS_AND_SLOTS = "input-operators-and-slots-v1"
INPUT_ORDERED_SLOTS = "input-operators-ordered-slots-v1"
INPUT_ORDERED_COUNTS = "input-evidence-counts-ordered-v1"
INPUT_EVIDENCE_FALLBACK = "input-evidence-fallback-v1"
SLOT_BUDGET_MODES = frozenset(
    (INPUT_OPERATORS_AND_SLOTS, INPUT_ORDERED_SLOTS, INPUT_ORDERED_COUNTS, INPUT_EVIDENCE_FALLBACK)
)
ORDERED_MODES = frozenset((INPUT_ORDERED_SLOTS, INPUT_ORDERED_COUNTS))
OPERATOR_TOKENS = {
    token: spelling.decode()
    for token, spelling in INPUT_LEXEMES.items()
    if spelling.decode() in OPCODE_SPELLINGS
}
SLOT_TOKENS = {
    token: spelling.decode()
    for token, spelling in INPUT_LEXEMES.items()
    if spelling.startswith(b"<")
}
NUMERIC_TOKENS = {token for token, spelling in SLOT_TOKENS.items() if spelling.startswith("<N")}


def constraint_manifest(training: dict) -> dict:
    mode = training.get("decoding_constraints", "none")
    if mode == "none":
        return {"mode": mode}
    if mode not in (INPUT_OPERATORS, *SLOT_BUDGET_MODES):
        raise ValueError(f"unsupported decoding constraints: {mode}")
    if not (
        training.get("input_tokenization") == LEXEME_INPUT
        and training.get("target_tokenization") == LEXEME_TARGET
    ):
        raise ValueError("input operator constraints require aligned input and target lexemes")
    if mode == INPUT_EVIDENCE_FALLBACK:
        policy = {
            "primary": constraint_manifest(
                {**training, "decoding_constraints": INPUT_OPERATORS_AND_SLOTS}
            ),
            "fallback": constraint_manifest(
                {**training, "decoding_constraints": INPUT_ORDERED_COUNTS}
            ),
            "proposal_strategy": (
                "return a verified primary proposal; otherwise try the strict fallback"
            ),
            "maximum_decoding_passes": 2,
        }
        return {
            "mode": mode,
            **policy,
            "sha256": hashlib.sha256(
                json.dumps(policy, sort_keys=True, separators=(",", ":")).encode()
            ).hexdigest(),
        }
    table = {str(token): opcode for token, opcode in OPERATOR_TOKENS.items()}
    if mode in SLOT_BUDGET_MODES:
        policy = {
            "operators": table,
            "slots": {str(k): v for k, v in SLOT_TOKENS.items()},
            "slot_budget": "generated prefix count must be less than input count",
        }
        if mode in ORDERED_MODES:
            policy["numeric_order"] = (
                "output numeric slots must be a subsequence of encoded input numeric slots"
            )
        if mode == INPUT_ORDERED_COUNTS:
            policy["operator_budget"] = (
                "generated operator prefix count must be less than input count"
            )
        return {
            "mode": mode,
            **policy,
            "sha256": hashlib.sha256(
                json.dumps(policy, sort_keys=True, separators=(",", ":")).encode()
            ).hexdigest(),
        }
    return {
        "mode": mode,
        "operators": table,
        "sha256": hashlib.sha256(
            json.dumps(table, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest(),
    }


def output_token_bias(
    evidence: bytes, training: dict, vocabulary_size: int = 259, *, prefix: Iterable[int] = ()
) -> list | None:
    """Apply source-only operator guidance and optional per-prefix slot-use limits.

    This guides search only. It does not arrange operators, recover source, or
    establish equivalence. ASCII fallback remains possible; verification is still
    required for every proposal.
    """
    mode = constraint_manifest(training)["mode"]
    if mode == "none":
        return None
    present = set(evidence)
    bias = [
        float("-inf") if token in OPERATOR_TOKENS and token not in present else 0.0
        for token in range(vocabulary_size)
    ]
    if mode in SLOT_BUDGET_MODES:
        prefix = list(prefix)
        source_counts, used = Counter(evidence), Counter(prefix)
        for token in SLOT_TOKENS:
            if used[token] >= source_counts[token]:
                bias[token] = float("-inf")
        if mode == INPUT_ORDERED_COUNTS:
            for token in OPERATOR_TOKENS:
                if used[token] >= source_counts[token]:
                    bias[token] = float("-inf")
        if mode in ORDERED_MODES:
            remaining = numeric_remainder(evidence, prefix)
            for token in NUMERIC_TOKENS - set(remaining):
                bias[token] = float("-inf")
    return bias


def numeric_remainder(evidence: bytes, prefix: Iterable[int]) -> list[int]:
    """Earliest subsequence matching preserves all possible future continuations."""
    source = [token for token in evidence if token in NUMERIC_TOKENS]
    cursor = 0
    for token in prefix:
        if token not in NUMERIC_TOKENS:
            continue
        while cursor < len(source) and source[cursor] != token:
            cursor += 1
        if cursor == len(source):
            raise ValueError("numeric operand order is absent from compiler evidence")
        cursor += 1
    return source[cursor:]


def validate_target_coverage(evidence: bytes, target: bytes, training: dict) -> None:
    if training.get("decoding_constraints") == INPUT_EVIDENCE_FALLBACK:
        validate_target_coverage(
            evidence, target, {**training, "decoding_constraints": INPUT_ORDERED_COUNTS}
        )
        return
    if constraint_manifest(training)["mode"] != "none":
        missing = (set(target) & OPERATOR_TOKENS.keys()) - set(evidence)
        if missing:
            raise ValueError(f"target operators absent from compiler evidence: {sorted(missing)}")
        if training.get("decoding_constraints") in SLOT_BUDGET_MODES:
            source_counts, target_counts = Counter(evidence), Counter(target)
            excess = {
                SLOT_TOKENS[k]: target_counts[k] - source_counts[k]
                for k in SLOT_TOKENS
                if target_counts[k] > source_counts[k]
            }
            if excess:
                raise ValueError(f"target operand use exceeds compiler evidence: {excess}")
            if training.get("decoding_constraints") in ORDERED_MODES:
                numeric_remainder(evidence, target)
            if training.get("decoding_constraints") == INPUT_ORDERED_COUNTS:
                if any(target_counts[k] > source_counts[k] for k in OPERATOR_TOKENS):
                    raise ValueError("target operator use exceeds compiler evidence")
