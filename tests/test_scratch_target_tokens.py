import pytest

from yaradec.training.target_tokens import (
    BYTE_TARGET,
    LEXEME_BYTES,
    LEXEME_TARGET,
    decode_target,
    encode_target,
)


@pytest.mark.parametrize(
    "template",
    [
        b"uint8(<N0>) + uint8(<N1>) == <N2>",
        b"for any i in (<N0>..<N1>) : (uint8(i) & <N2> == <N3>)",
        b"$<S0> and (uint16(<N0>) >= <N1> or #<S0> > <N2>)",
        b"not (uint8(<N0>) != <N1> and uint16be(<N2>) == <N3>)",
        b"unmerged_identifier(<N99>) <= -17",
    ],
)
def test_lexeme_targets_round_trip_without_changing_conditions(template: bytes) -> None:
    encoded = encode_target(template, LEXEME_TARGET)
    assert decode_target(encoded, LEXEME_TARGET) == template
    assert len(encoded) < len(template)
    assert encode_target(template, BYTE_TARGET) == template
    assert decode_target(template, BYTE_TARGET) == template


def test_lexeme_codec_rejects_unknown_symbols_and_non_ascii_templates() -> None:
    with pytest.raises(ValueError, match="unknown target lexeme"):
        decode_target(bytes([max(LEXEME_BYTES) + 1]), LEXEME_TARGET)
    with pytest.raises(ValueError, match="require ASCII"):
        encode_target("é".encode(), LEXEME_TARGET)
    with pytest.raises(ValueError, match="unsupported target"):
        encode_target(b"true", "typo")
