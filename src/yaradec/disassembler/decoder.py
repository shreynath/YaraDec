"""Table-driven decoder for YARA 4.5.8 condition bytecode."""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

from yaradec.binary.format import CODE
from yaradec.binary.parser import ArenaFile, ArenaRef, read_ref
from yaradec.disassembler.opcodes import OPCODES, Flow, Opcode, OperandKind
from yaradec.errors import DecodeError
from yaradec.limits import MAX_INSTRUCTIONS


@dataclass
class Instruction:
    offset: int
    opcode: int
    name: str
    length: int
    raw: bytes
    flow: Flow
    jump_target: int | None = None
    rule_index: int | None = None
    immediate: int | None = None
    reference: ArenaRef | None = None
    comments: list[str] = field(default_factory=list)

    @property
    def next_offset(self) -> int:
        return self.offset + self.length

    @property
    def falls_through(self) -> bool:
        return self.flow is not Flow.HALT

    def text(self) -> str:
        operand = _format_operand(self)
        return f"{self.offset:06d}  {self.name:<16}  {operand}"

    def to_dict(self) -> dict[str, object]:
        ref = None
        if self.reference is not None:
            ref = {"buffer_id": self.reference.buffer_id, "offset": self.reference.offset}
        return {
            "offset": self.offset,
            "opcode": self.opcode,
            "name": self.name,
            "length": self.length,
            "raw": self.raw.hex(),
            "flow": self.flow.value,
            "jump_target": self.jump_target,
            "rule_index": self.rule_index,
            "immediate": self.immediate,
            "reference": ref,
        }


def disassemble(arena: ArenaFile, *, max_instructions: int = MAX_INSTRUCTIONS) -> list[Instruction]:
    code = arena.section(CODE).data
    reloc_sites = arena.reloc_sites(CODE)
    instructions: list[Instruction] = []
    cursor = 0
    while cursor < len(code):
        if len(instructions) >= max_instructions:
            raise DecodeError(f"instruction limit {max_instructions} exceeded")
        instructions.append(_decode_one(code, cursor, reloc_sites))
        cursor = instructions[-1].next_offset
    _check_targets(instructions, len(code))
    return instructions


def _decode_one(
    code: bytes,
    offset: int,
    reloc_sites: set[int],
    *,
    opcodes: dict[int, Opcode] = OPCODES,
) -> Instruction:
    opcode = code[offset]
    spec = opcodes.get(opcode)
    if spec is None:
        raise DecodeError(
            f"unsupported opcode 0x{opcode:02x} at code offset {offset}; "
            "refusing to guess its length"
        )
    kind = spec.operand
    if kind is OperandKind.NONE:
        length = 1
        immediate = None
        reference = None
        jump = None
        rule_index = None
    elif kind is OperandKind.U8:
        length = 2
        _need(code, offset, length)
        immediate = code[offset + 1]
        reference = None
        jump = None
        rule_index = None
    elif kind is OperandKind.U16:
        length = 3
        _need(code, offset, length)
        immediate = struct.unpack_from("<H", code, offset + 1)[0]
        reference = None
        jump = None
        rule_index = None
    elif kind is OperandKind.U32:
        length = 5
        _need(code, offset, length)
        immediate = struct.unpack_from("<I", code, offset + 1)[0]
        reference = None
        jump = None
        rule_index = None
    elif kind is OperandKind.I32_JUMP:
        length = 5
        _need(code, offset, length)
        relative = struct.unpack_from("<i", code, offset + 1)[0]
        immediate = relative
        reference = None
        jump = offset + relative
        rule_index = None
    elif kind is OperandKind.IMM64:
        length = 9
        _need(code, offset, length)
        operand_at = offset + 1
        if operand_at in reloc_sites:
            reference = read_ref(code, operand_at)
            immediate = None
        else:
            reference = None
            immediate = struct.unpack_from("<q", code, operand_at)[0]
        jump = None
        rule_index = immediate if spec.name in {"OP_PUSH_RULE", "OP_MATCH_RULE"} else None
    elif kind is OperandKind.INIT_RULE:
        length = 9
        _need(code, offset, length)
        relative = struct.unpack_from("<i", code, offset + 1)[0]
        rule_index = struct.unpack_from("<I", code, offset + 5)[0]
        immediate = relative
        reference = None
        jump = offset + relative
    else:
        raise DecodeError(f"unhandled operand kind {kind}")

    return Instruction(
        offset=offset,
        opcode=opcode,
        name=spec.name,
        length=length,
        raw=code[offset : offset + length],
        flow=spec.flow,
        jump_target=jump,
        rule_index=rule_index,
        immediate=immediate,
        reference=reference,
    )


def _need(code: bytes, offset: int, length: int) -> None:
    if offset + length > len(code):
        raise DecodeError(
            f"instruction at {offset} needs {length} bytes but only {len(code) - offset} remain"
        )


def _check_targets(instructions: list[Instruction], code_size: int) -> None:
    starts = {item.offset for item in instructions}
    for item in instructions:
        if item.jump_target is None:
            continue
        if item.jump_target < 0 or item.jump_target > code_size:
            raise DecodeError(
                f"{item.name} at {item.offset} jumps to {item.jump_target}, "
                f"outside code of size {code_size}"
            )
        if item.jump_target != code_size and item.jump_target not in starts:
            raise DecodeError(
                f"{item.name} at {item.offset} jumps to {item.jump_target}, "
                "which is not an instruction boundary"
            )


def _format_operand(item: Instruction) -> str:
    parts: list[str] = []
    if item.reference is not None:
        parts.append(f"ref {item.reference.buffer_id}:{item.reference.offset}")
    elif item.name == "OP_INIT_RULE":
        parts.append(f"rule {item.rule_index} -> {item.jump_target}")
    elif item.jump_target is not None:
        parts.append(f"-> {item.jump_target}")
    elif item.rule_index is not None:
        parts.append(f"rule {item.rule_index}")
    elif item.immediate is not None:
        parts.append(str(item.immediate))
    return " ".join(parts) if parts else "-"
