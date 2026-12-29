"""Lossless compiler-evidence tokens aligned with the local target vocabulary."""

from __future__ import annotations

import hashlib
import json
import re

from yaradec.training.target_tokens import LEXEME_BYTES

BYTE_INPUT = "bytes"
LEXEME_INPUT = "yara-evidence-lexemes-v1"
OPCODE_SPELLINGS = {
    "OP_UINT8": "uint8",
    "OP_UINT16": "uint16",
    "OP_UINT32": "uint32",
    "OP_UINT16BE": "uint16be",
    "OP_UINT32BE": "uint32be",
    "OP_INT8": "int8",
    "OP_INT16": "int16",
    "OP_INT32": "int32",
    "OP_INT16BE": "int16be",
    "OP_INT32BE": "int32be",
    "OP_FILESIZE": "filesize",
    "OP_INT_EQ": " == ",
    "OP_INT_NEQ": " != ",
    "OP_INT_LE": " <= ",
    "OP_INT_GE": " >= ",
    "OP_INT_LT": " < ",
    "OP_INT_GT": " > ",
    "OP_INT_ADD": " + ",
    "OP_INT_SUB": " - ",
    "OP_INT_MUL": " * ",
    "OP_INT_DIV": " \\ ",
    "OP_MOD": " % ",
    "OP_BITWISE_AND": " & ",
    "OP_BITWISE_OR": " | ",
    "OP_BITWISE_XOR": " ^ ",
    "OP_SHL": " << ",
    "OP_SHR": " >> ",
    "OP_AND": " and ",
    "OP_OR": " or ",
    "OP_NOT": "not ",
}
_target_ids = {value.decode(): token for token, value in LEXEME_BYTES.items()}
INPUT_LEXEMES = {_target_ids[value]: name.encode() for name, value in OPCODE_SPELLINGS.items()}
INPUT_LEXEMES.update(
    {token: value for token, value in LEXEME_BYTES.items() if value.startswith(b"<")}
)
assert len(INPUT_LEXEMES) == len(OPCODE_SPELLINGS) + 60
_matches = sorted(INPUT_LEXEMES.items(), key=lambda item: -len(item[1]))
_ids = {spelling: bytes([token]) for token, spelling in _matches}
_pattern = re.compile(b"|".join(re.escape(spelling) for _, spelling in _matches))


def validate_input_mode(mode: str) -> None:
    if mode not in (BYTE_INPUT, LEXEME_INPUT):
        raise ValueError(f"unsupported input tokenization: {mode}")


def encode_evidence(evidence: bytes, mode: str = BYTE_INPUT) -> bytes:
    validate_input_mode(mode)
    if mode == BYTE_INPUT:
        return evidence
    if not evidence.isascii():
        raise ValueError("evidence lexemes require ASCII compiler evidence")
    return _pattern.sub(lambda match: _ids[match.group()], evidence)


def decode_evidence(tokens: bytes, mode: str = BYTE_INPUT) -> bytes:
    validate_input_mode(mode)
    if mode == BYTE_INPUT:
        return tokens
    result = bytearray()
    for token in tokens:
        if token < 128:
            result.append(token)
        elif token in INPUT_LEXEMES:
            result.extend(INPUT_LEXEMES[token])
        else:
            raise ValueError(f"unknown input lexeme token: {token}")
    return bytes(result)


def input_codec_manifest(mode: str = BYTE_INPUT) -> dict[str, object]:
    validate_input_mode(mode)
    result: dict[str, object] = {"mode": mode}
    if mode == LEXEME_INPUT:
        table = {str(token): value.decode() for token, value in INPUT_LEXEMES.items()}
        result.update(
            lexemes=table,
            sha256=hashlib.sha256(
                json.dumps(table, sort_keys=True, separators=(",", ":")).encode()
            ).hexdigest(),
        )
    return result


def validate_input_transition(
    parent: dict | None,
    mode: str,
    *,
    retokenize: bool,
    weights_only: bool,
) -> None:
    validate_input_mode(mode)
    if retokenize and not (parent is not None and weights_only and mode == LEXEME_INPUT):
        raise ValueError("input retokenization requires weights-only resume and evidence lexemes")
    if parent is None:
        return
    previous = parent.get("input_tokenization", BYTE_INPUT)
    validate_input_mode(previous)
    if previous != mode and not retokenize:
        raise ValueError("input format changed without explicit retokenization")
    if retokenize and previous != BYTE_INPUT:
        raise ValueError("input retokenization requires a byte-input parent")
    if previous != BYTE_INPUT and parent.get("input_codec") != input_codec_manifest(previous):
        raise ValueError("parent input codec does not match this implementation")
