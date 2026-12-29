"""Lossless, project-defined YARA target tokens; no pretrained tokenizer."""

from __future__ import annotations

import hashlib
import json

BYTE_TARGET = "bytes"
LEXEME_TARGET = "yara-lexemes-v1"
LEXEMES = (
    "uint16be",
    "uint32be",
    "int16be",
    "int32be",
    "uint8",
    "uint16",
    "uint32",
    "int8",
    "int16",
    "int32",
    "filesize",
    " and ",
    " or ",
    "not ",
    "for any ",
    "for all ",
    "any of ",
    "all of ",
    " of ",
    " in ",
    " : ",
    " == ",
    " != ",
    " <= ",
    " >= ",
    " << ",
    " >> ",
    " + ",
    " - ",
    " * ",
    " \\ ",
    " % ",
    " & ",
    " | ",
    " ^ ",
    " < ",
    " > ",
    "..",
    ", ",
    *(f"<N{i}>" for i in range(32)),
    *(f"<S{i}>" for i in range(16)),
    *(f"<R{i}>" for i in range(4)),
    *(f"<T{i}>" for i in range(8)),
)
assert len(LEXEMES) <= 128 and len(LEXEMES) == len(set(LEXEMES))
LEXEME_BYTES = {128 + index: value.encode("ascii") for index, value in enumerate(LEXEMES)}
MATCH_ORDER = sorted(LEXEME_BYTES.items(), key=lambda item: -len(item[1]))

TOKEN_CATEGORIES = frozenset({"read_function", "comparison", "arithmetic", "operand_slot", "other"})


def token_category(token: int) -> str:
    value = LEXEME_BYTES.get(token, b"").decode()
    if value.startswith(("uint", "int")):
        return "read_function"
    if value.startswith("<"):
        return "operand_slot"
    if value.strip() in {"==", "!=", "<=", ">=", "<", ">"}:
        return "comparison"
    if value.strip() in {"+", "-", "*", "\\", "%", "&", "|", "^", "<<", ">>"}:
        return "arithmetic"
    return "other"


def target_codec_manifest(mode: str = BYTE_TARGET) -> dict[str, object]:
    validate_target_mode(mode)
    result: dict[str, object] = {"mode": mode}
    if mode == LEXEME_TARGET:
        table = {str(token): value.decode("ascii") for token, value in LEXEME_BYTES.items()}
        result.update(
            lexemes=table,
            sha256=hashlib.sha256(
                json.dumps(table, sort_keys=True, separators=(",", ":")).encode()
            ).hexdigest(),
        )
    return result


def validate_target_mode(mode: str) -> None:
    if mode not in (BYTE_TARGET, LEXEME_TARGET):
        raise ValueError(f"unsupported target tokenization: {mode}")


def encode_target(template: bytes, mode: str = BYTE_TARGET) -> bytes:
    validate_target_mode(mode)
    if mode == BYTE_TARGET:
        return template
    if not template.isascii():
        raise ValueError("lexeme targets require ASCII condition templates")
    output = bytearray()
    offset = 0
    while offset < len(template):
        for token, spelling in MATCH_ORDER:
            if template.startswith(spelling, offset):
                output.append(token)
                offset += len(spelling)
                break
        else:
            output.append(template[offset])
            offset += 1
    return bytes(output)


def decode_target(tokens: bytes, mode: str = BYTE_TARGET) -> bytes:
    validate_target_mode(mode)
    if mode == BYTE_TARGET:
        return tokens
    output = bytearray()
    for token in tokens:
        if token < 128:
            output.append(token)
        elif token in LEXEME_BYTES:
            output.extend(LEXEME_BYTES[token])
        else:
            raise ValueError(f"unknown target lexeme token: {token}")
    return bytes(output)
