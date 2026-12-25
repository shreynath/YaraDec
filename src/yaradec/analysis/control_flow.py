"""Basic-block control-flow graph for decoded condition bytecode."""

from __future__ import annotations

from dataclasses import dataclass

from yaradec.disassembler.decoder import Instruction
from yaradec.disassembler.opcodes import Flow


@dataclass
class BasicBlock:
    start: int
    instructions: list[Instruction]

    @property
    def end(self) -> int:
        if not self.instructions:
            return self.start
        return self.instructions[-1].next_offset

    def successors(self) -> list[int]:
        if not self.instructions:
            return []
        last = self.instructions[-1]
        targets: list[int] = []
        if last.falls_through:
            targets.append(last.next_offset)
        if last.jump_target is not None and last.jump_target not in targets:
            targets.append(last.jump_target)
        return targets

    def to_dict(self) -> dict[str, object]:
        return {
            "start": self.start,
            "end": self.end,
            "successors": self.successors(),
            "instructions": [item.to_dict() for item in self.instructions],
        }


def build_cfg(instructions: list[Instruction]) -> list[BasicBlock]:
    if not instructions:
        return []
    leaders = {instructions[0].offset}
    by_offset = {item.offset: item for item in instructions}
    for item in instructions:
        if item.flow in {Flow.JUMP, Flow.POP_JUMP, Flow.RULE} and item.jump_target is not None:
            if item.jump_target in by_offset:
                leaders.add(item.jump_target)
            if item.falls_through and item.next_offset in by_offset:
                leaders.add(item.next_offset)
        if item.flow is Flow.HALT and item.next_offset in by_offset:
            leaders.add(item.next_offset)
    blocks: list[BasicBlock] = []
    current: list[Instruction] = []
    for item in instructions:
        if item.offset in leaders and current:
            blocks.append(BasicBlock(current[0].offset, current))
            current = []
        current.append(item)
        if item.flow is not Flow.NEXT:
            blocks.append(BasicBlock(current[0].offset, current))
            current = []
    if current:
        blocks.append(BasicBlock(current[0].offset, current))
    return blocks
