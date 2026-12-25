"""Decoder tests that do not need libyara."""

from __future__ import annotations

import struct

import pytest

from tests.helpers import empty_compiler_file
from yaradec.binary.parser import parse_compiled_file
from yaradec.disassembler.decoder import disassemble
from yaradec.errors import DecodeError


def _program() -> bytes:
    # OP_INIT_RULE jumps to HALT, then pushes 1 and matches rule 0.
    init_jump = 20
    return (
        bytes([0x1C])
        + struct.pack("<iI", init_jump, 0)
        + bytes([0x3F, 0x01])
        + bytes([0x1D])
        + struct.pack("<q", 0)
        + bytes([0xFF])
    )


def test_known_program_decodes() -> None:
    instructions = disassemble(parse_compiled_file(empty_compiler_file(_program())))
    assert [item.name for item in instructions] == [
        "OP_INIT_RULE",
        "OP_PUSH_8",
        "OP_MATCH_RULE",
        "OP_HALT",
    ]
    assert instructions[0].jump_target == 20
    assert instructions[1].immediate == 1
    assert instructions[2].rule_index == 0


def test_unknown_opcode_does_not_skip() -> None:
    with pytest.raises(DecodeError, match="unsupported opcode"):
        disassemble(parse_compiled_file(empty_compiler_file(b"\x00")))


def test_truncated_operand() -> None:
    with pytest.raises(DecodeError, match="needs"):
        disassemble(parse_compiled_file(empty_compiler_file(bytes([0x3F]))))


def test_jump_into_operand_is_rejected() -> None:
    code = bytes([0x2F]) + struct.pack("<i", 2) + bytes([0xFF])
    with pytest.raises(DecodeError, match="instruction boundary"):
        disassemble(parse_compiled_file(empty_compiler_file(code)))
