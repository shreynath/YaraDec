"""Opcode numbers and operand widths from YARA 4.5.8 exec.h and exec.c.

An opcode is listed only when exec.c has a case for it. Widths come from the
bytes that case consumes. Unknown opcodes are rejected instead of skipped.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


class OperandKind(Enum):
    NONE = "none"
    U8 = "u8"
    U16 = "u16"
    U32 = "u32"
    I32_JUMP = "i32_jump"
    IMM64 = "imm64"
    INIT_RULE = "init_rule"


class Flow(Enum):
    NEXT = "next"
    JUMP = "jump"
    POP_JUMP = "pop_jump"
    HALT = "halt"
    RULE = "rule"


@dataclass(frozen=True)
class Opcode:
    code: int
    name: str
    operand: OperandKind
    flow: Flow = Flow.NEXT


def _op(
    code: int,
    name: str,
    operand: OperandKind = OperandKind.NONE,
    flow: Flow = Flow.NEXT,
) -> Opcode:
    return Opcode(code, name, operand, flow)


# Codes and names are the OP_* macros in exec.h. Operand kinds are the
# matching cases in yr_execute_code.
OPCODES: dict[int, Opcode] = {
    item.code: item
    for item in (
        _op(1, "OP_AND"),
        _op(2, "OP_OR"),
        _op(3, "OP_NOT"),
        _op(4, "OP_BITWISE_NOT"),
        _op(5, "OP_BITWISE_AND"),
        _op(6, "OP_BITWISE_OR"),
        _op(7, "OP_BITWISE_XOR"),
        _op(8, "OP_SHL"),
        _op(9, "OP_SHR"),
        _op(10, "OP_MOD"),
        _op(11, "OP_INT_TO_DBL", OperandKind.IMM64),
        _op(12, "OP_STR_TO_BOOL"),
        _op(13, "OP_PUSH", OperandKind.IMM64),
        _op(14, "OP_POP"),
        _op(15, "OP_CALL", OperandKind.IMM64),
        _op(16, "OP_OBJ_LOAD", OperandKind.IMM64),
        _op(17, "OP_OBJ_VALUE"),
        _op(18, "OP_OBJ_FIELD", OperandKind.IMM64),
        _op(19, "OP_INDEX_ARRAY"),
        _op(20, "OP_COUNT"),
        _op(21, "OP_LENGTH"),
        _op(22, "OP_FOUND"),
        _op(23, "OP_FOUND_AT"),
        _op(24, "OP_FOUND_IN"),
        _op(25, "OP_OFFSET"),
        _op(26, "OP_OF", OperandKind.IMM64),
        _op(27, "OP_PUSH_RULE", OperandKind.IMM64),
        _op(28, "OP_INIT_RULE", OperandKind.INIT_RULE, Flow.RULE),
        _op(29, "OP_MATCH_RULE", OperandKind.IMM64),
        _op(30, "OP_INCR_M", OperandKind.IMM64),
        _op(31, "OP_CLEAR_M", OperandKind.IMM64),
        _op(32, "OP_ADD_M", OperandKind.IMM64),
        _op(33, "OP_POP_M", OperandKind.IMM64),
        _op(34, "OP_PUSH_M", OperandKind.IMM64),
        _op(35, "OP_SET_M", OperandKind.IMM64),
        _op(36, "OP_SWAPUNDEF", OperandKind.IMM64),
        _op(37, "OP_FILESIZE"),
        _op(38, "OP_ENTRYPOINT"),
        _op(40, "OP_MATCHES"),
        _op(41, "OP_IMPORT", OperandKind.IMM64),
        _op(42, "OP_LOOKUP_DICT"),
        _op(44, "OP_JUNDEF_P", OperandKind.I32_JUMP, Flow.POP_JUMP),
        _op(45, "OP_JNUNDEF", OperandKind.I32_JUMP, Flow.JUMP),
        _op(47, "OP_JFALSE", OperandKind.I32_JUMP, Flow.JUMP),
        _op(48, "OP_JFALSE_P", OperandKind.I32_JUMP, Flow.POP_JUMP),
        _op(49, "OP_JTRUE", OperandKind.I32_JUMP, Flow.JUMP),
        _op(50, "OP_JTRUE_P", OperandKind.I32_JUMP, Flow.POP_JUMP),
        _op(51, "OP_JL_P", OperandKind.I32_JUMP, Flow.POP_JUMP),
        _op(52, "OP_JLE_P", OperandKind.I32_JUMP, Flow.POP_JUMP),
        _op(53, "OP_ITER_NEXT"),
        _op(54, "OP_ITER_START_ARRAY"),
        _op(55, "OP_ITER_START_DICT"),
        _op(56, "OP_ITER_START_INT_RANGE"),
        _op(57, "OP_ITER_START_INT_ENUM"),
        _op(58, "OP_ITER_START_STRING_SET"),
        _op(59, "OP_ITER_CONDITION"),
        _op(60, "OP_ITER_END"),
        _op(61, "OP_JZ", OperandKind.I32_JUMP, Flow.JUMP),
        _op(62, "OP_JZ_P", OperandKind.I32_JUMP, Flow.POP_JUMP),
        _op(63, "OP_PUSH_8", OperandKind.U8),
        _op(64, "OP_PUSH_16", OperandKind.U16),
        _op(65, "OP_PUSH_32", OperandKind.U32),
        _op(66, "OP_PUSH_U"),
        _op(67, "OP_CONTAINS"),
        _op(68, "OP_STARTSWITH"),
        _op(69, "OP_ENDSWITH"),
        _op(70, "OP_ICONTAINS"),
        _op(71, "OP_ISTARTSWITH"),
        _op(72, "OP_IENDSWITH"),
        _op(73, "OP_IEQUALS"),
        _op(74, "OP_OF_PERCENT", OperandKind.IMM64),
        _op(75, "OP_OF_FOUND_IN"),
        _op(76, "OP_COUNT_IN"),
        _op(77, "OP_DEFINED"),
        _op(78, "OP_ITER_START_TEXT_STRING_SET"),
        _op(79, "OP_OF_FOUND_AT"),
        _op(100, "OP_INT_EQ"),
        _op(101, "OP_INT_NEQ"),
        _op(102, "OP_INT_LT"),
        _op(103, "OP_INT_GT"),
        _op(104, "OP_INT_LE"),
        _op(105, "OP_INT_GE"),
        _op(106, "OP_INT_ADD"),
        _op(107, "OP_INT_SUB"),
        _op(108, "OP_INT_MUL"),
        _op(109, "OP_INT_DIV"),
        _op(110, "OP_INT_MINUS"),
        _op(120, "OP_DBL_EQ"),
        _op(121, "OP_DBL_NEQ"),
        _op(122, "OP_DBL_LT"),
        _op(123, "OP_DBL_GT"),
        _op(124, "OP_DBL_LE"),
        _op(125, "OP_DBL_GE"),
        _op(126, "OP_DBL_ADD"),
        _op(127, "OP_DBL_SUB"),
        _op(128, "OP_DBL_MUL"),
        _op(129, "OP_DBL_DIV"),
        _op(130, "OP_DBL_MINUS"),
        _op(140, "OP_STR_EQ"),
        _op(141, "OP_STR_NEQ"),
        _op(142, "OP_STR_LT"),
        _op(143, "OP_STR_GT"),
        _op(144, "OP_STR_LE"),
        _op(145, "OP_STR_GE"),
        _op(240, "OP_INT8"),
        _op(241, "OP_INT16"),
        _op(242, "OP_INT32"),
        _op(243, "OP_UINT8"),
        _op(244, "OP_UINT16"),
        _op(245, "OP_UINT32"),
        _op(246, "OP_INT8BE"),
        _op(247, "OP_INT16BE"),
        _op(248, "OP_INT32BE"),
        _op(249, "OP_UINT8BE"),
        _op(250, "OP_UINT16BE"),
        _op(251, "OP_UINT32BE"),
        _op(254, "OP_NOP"),
        _op(255, "OP_HALT", flow=Flow.HALT),
    )
}
