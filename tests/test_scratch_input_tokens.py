import pytest

from yaradec.training.input_tokens import (
    BYTE_INPUT,
    INPUT_LEXEMES,
    LEXEME_INPUT,
    decode_evidence,
    encode_evidence,
    input_codec_manifest,
    validate_input_transition,
)
from yaradec.training.target_tokens import LEXEME_BYTES


@pytest.mark.parametrize(
    "evidence",
    [
        b"0 OP_PUSH_8 value=<N0> slot_new literal_one\n2 OP_UINT16BE\n3 OP_INT_EQ\n",
        b"RULES 0=<R0>\nSTRINGS 0=$<S0>\nOP_PUSH_M control\nOP_INT_MINUS\n",
        b"OP_NOT\nOP_UINT16\nOP_UINT8\nOP_JFALSE jump\nOP_AND\n",
        b"unknown <N99> OP_UINT16_UNKNOWN <T7> <N31>\n",
    ],
)
def test_evidence_round_trip_preserves_every_compiler_fact(evidence: bytes) -> None:
    encoded = encode_evidence(evidence, LEXEME_INPUT)
    assert len(encoded) < len(evidence)
    assert decode_evidence(encoded, LEXEME_INPUT) == evidence
    assert encode_evidence(evidence, BYTE_INPUT) == evidence


def test_evidence_tokens_share_semantic_target_ids() -> None:
    read = encode_evidence(b"OP_UINT8", LEXEME_INPUT)
    compare = encode_evidence(b"OP_INT_EQ", LEXEME_INPUT)
    assert len(read) == len(compare) == 1
    assert LEXEME_BYTES[read[0]] == b"uint8"
    assert LEXEME_BYTES[compare[0]] == b" == "
    assert input_codec_manifest(LEXEME_INPUT)["lexemes"][str(read[0])] == "OP_UINT8"


def test_unknown_evidence_tokens_and_non_ascii_are_rejected() -> None:
    with pytest.raises(ValueError, match="ASCII"):
        encode_evidence(b"\xff", LEXEME_INPUT)
    missing = next(i for i in range(128, 256) if i not in INPUT_LEXEMES)
    with pytest.raises(ValueError, match="unknown input"):
        decode_evidence(bytes([missing]), LEXEME_INPUT)
    with pytest.raises(ValueError, match="unsupported input"):
        encode_evidence(b"OP_UINT8", "unknown")


def test_input_transition_requires_explicit_weights_only_migration() -> None:
    parent = {"input_tokenization": BYTE_INPUT}
    validate_input_transition(parent, BYTE_INPUT, retokenize=False, weights_only=False)
    with pytest.raises(ValueError, match="explicit retokenization"):
        validate_input_transition(parent, LEXEME_INPUT, retokenize=False, weights_only=True)
    with pytest.raises(ValueError, match="weights-only"):
        validate_input_transition(parent, LEXEME_INPUT, retokenize=True, weights_only=False)
    validate_input_transition(parent, LEXEME_INPUT, retokenize=True, weights_only=True)
    with pytest.raises(ValueError, match="weights-only"):
        validate_input_transition(None, LEXEME_INPUT, retokenize=True, weights_only=True)


def test_resumed_evidence_codec_must_match_its_recorded_table() -> None:
    parent = {"input_tokenization": LEXEME_INPUT, "input_codec": input_codec_manifest(LEXEME_INPUT)}
    validate_input_transition(parent, LEXEME_INPUT, retokenize=False, weights_only=False)
    with pytest.raises(ValueError, match="byte-input parent"):
        validate_input_transition(parent, LEXEME_INPUT, retokenize=True, weights_only=True)
    with pytest.raises(ValueError, match="does not match"):
        validate_input_transition(
            {**parent, "input_codec": {}}, LEXEME_INPUT, retokenize=False, weights_only=False
        )
