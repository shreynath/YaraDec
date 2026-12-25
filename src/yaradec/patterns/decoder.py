"""Decoder for YARA 4.5.8 RE_CODE programs referenced by AC matches."""

from __future__ import annotations

import struct
from dataclasses import dataclass

from yaradec.binary.format import (
    AC_STATE_MATCHES_POOL,
    RE_CODE,
    SIZE_STRING,
    STRING_FLAGS_DOT_ALL,
    STRINGS,
)
from yaradec.binary.parser import ArenaFile, read_ref
from yaradec.errors import DecodeError, UnsupportedConstruct

_OPS: dict[int, tuple[str, int]] = {
    0xA0: ("ANY", 0),
    0xA2: ("LITERAL", 1),
    0xA4: ("MASKED_LITERAL", 2),
    0xA5: ("CLASS", 33),
    0xA7: ("WORD_CHAR", 0),
    0xA8: ("NON_WORD_CHAR", 0),
    0xA9: ("SPACE", 0),
    0xAA: ("NON_SPACE", 0),
    0xAB: ("DIGIT", 0),
    0xAC: ("NON_DIGIT", 0),
    0xAD: ("MATCH", 0),
    0xAE: ("NOT_LITERAL", 1),
    0xAF: ("MASKED_NOT_LITERAL", 2),
    0xB0: ("ANCHOR_END", 0),
    0xB1: ("ANCHOR_START", 0),
    0xB2: ("WORD_BOUNDARY", 0),
    0xB3: ("NON_WORD_BOUNDARY", 0),
    0xB4: ("REPEAT_ANY_GREEDY", 4),
    0xB5: ("REPEAT_ANY_UNGREEDY", 4),
    0xC0: ("SPLIT_A", 3),
    0xC1: ("SPLIT_B", 3),
    0xC2: ("JUMP", 2),
    0xC3: ("REPEAT_START_GREEDY", 8),
    0xC4: ("REPEAT_END_GREEDY", 8),
    0xC5: ("REPEAT_START_UNGREEDY", 8),
    0xC6: ("REPEAT_END_UNGREEDY", 8),
}

_LINEAR_RECONSTRUCTED = {
    "ANY",
    "LITERAL",
    "MASKED_LITERAL",
    "CLASS",
    "WORD_CHAR",
    "NON_WORD_CHAR",
    "SPACE",
    "NON_SPACE",
    "DIGIT",
    "NON_DIGIT",
    "MATCH",
    "ANCHOR_END",
    "ANCHOR_START",
    "WORD_BOUNDARY",
    "NON_WORD_BOUNDARY",
    "REPEAT_ANY_GREEDY",
    "REPEAT_ANY_UNGREEDY",
}
_CONSTRAINED_GRAPH = {
    "SPLIT_A",
    "SPLIT_B",
    "JUMP",
    "REPEAT_START_GREEDY",
    "REPEAT_END_GREEDY",
    "REPEAT_START_UNGREEDY",
    "REPEAT_END_UNGREEDY",
}


@dataclass(frozen=True)
class PatternInstruction:
    offset: int
    opcode: int
    name: str
    operand: bytes

    def to_dict(self) -> dict[str, object]:
        return {
            "offset": self.offset,
            "opcode": self.opcode,
            "name": self.name,
            "operand_hex": self.operand.hex(),
        }


@dataclass(frozen=True)
class PatternProgramReference:
    pool_index: int
    forward_offset: int
    backward_offset: int | None


def pattern_program_candidates(arena: ArenaFile) -> dict[int, list[PatternProgramReference]]:
    """Return every match-pool verifier reference for each string record."""
    pool = arena.section(AC_STATE_MATCHES_POOL).data
    if len(pool) % 40:
        raise DecodeError("AC match pool size is not a multiple of 40")
    refs: dict[int, list[PatternProgramReference]] = {}
    seen: dict[int, set[tuple[int, int | None]]] = {}
    for base in range(0, len(pool), 40):
        string_ref = read_ref(pool, base)
        forward_ref = read_ref(pool, base + 8)
        backward_ref = read_ref(pool, base + 16)
        if (
            string_ref.buffer_id != STRINGS
            or string_ref.offset % SIZE_STRING
            or forward_ref.buffer_id != RE_CODE
        ):
            continue
        index = string_ref.offset // SIZE_STRING
        backward = backward_ref.offset if backward_ref.buffer_id == RE_CODE else None
        key = (forward_ref.offset, backward)
        if key in seen.setdefault(index, set()):
            continue
        seen[index].add(key)
        refs.setdefault(index, []).append(
            PatternProgramReference(base // 40, forward_ref.offset, backward)
        )
    return refs


def pattern_opcode_inventory() -> list[dict[str, object]]:
    """Machine-readable support matrix for all exact-4.5.8 RE opcodes."""
    inventory = []
    for opcode, (name, operand_bytes) in sorted(_OPS.items()):
        if name in _LINEAR_RECONSTRUCTED:
            status = "reconstructed_linear"
        elif name in _CONSTRAINED_GRAPH:
            status = "reconstructed_structured_graph"
        else:
            status = "decoded_only"
        inventory.append(
            {
                "opcode": opcode,
                "opcode_hex": f"0x{opcode:02X}",
                "name": name,
                "operand_bytes": operand_bytes,
                "status": status,
                "tests": ["tests/test_patterns.py"],
            }
        )
    return inventory


def pattern_program_refs(arena: ArenaFile) -> dict[int, tuple[int, int | None]]:
    """Return forward/backward verification programs by string-record index."""
    pool = arena.section(AC_STATE_MATCHES_POOL).data
    refs: dict[int, tuple[int, int | None]] = {}
    if len(pool) % 40:
        raise DecodeError("AC match pool size is not a multiple of 40")
    for base in range(0, len(pool), 40):
        string_ref = read_ref(pool, base)
        forward_ref = read_ref(pool, base + 8)
        backward_ref = read_ref(pool, base + 16)
        if (
            string_ref.buffer_id != STRINGS
            or string_ref.offset % SIZE_STRING
            or forward_ref.buffer_id != RE_CODE
        ):
            continue
        index = string_ref.offset // SIZE_STRING
        backward = backward_ref.offset if backward_ref.buffer_id == RE_CODE else None
        candidate = (forward_ref.offset, backward)
        if index not in refs or candidate[0] < refs[index][0]:
            refs[index] = candidate
    expanded: dict[int, tuple[int, int | None]] = {}
    program_starts = _instruction_program_starts(arena)
    for index, (forward, backward) in refs.items():
        if backward is not None:
            try:
                forward_program = decode_program(arena, forward)
            except DecodeError:
                forward_program = []
            if forward_program and not any(
                item.name.startswith(("SPLIT", "JUMP", "REPEAT_START", "REPEAT_END"))
                for item in forward_program
            ):
                expanded[index] = (forward, backward)
                continue
        start = _expand_control_start(arena, forward, program_starts)
        # Once the start was expanded to a complete anchor/control-flow graph,
        # the AC entry's branch-local backward verifier is redundant.
        expanded[index] = (start, None if start != forward else backward)
    return expanded


def decode_referenced_program(
    arena: ArenaFile,
    forward_offset: int,
    backward_offset: int | None,
) -> list[PatternInstruction]:
    """Join the reverse prefix verifier with the forward suffix verifier."""
    forward = decode_program(arena, forward_offset)
    if backward_offset is None:
        return forward
    backward = decode_program(arena, backward_offset)
    prefix = backward[:-1]
    reversible = _LINEAR_RECONSTRUCTED - {"MATCH"}
    if any(item.name not in reversible for item in prefix):
        raise UnsupportedConstruct(
            "backward pattern program is outside the reversible linear subset"
        )
    return [*reversed(prefix), *forward]


def recover_referenced_pattern(
    arena: ArenaFile,
    forward_offset: int,
    backward_offset: int | None,
    *,
    kind: str,
    flags: int = 0,
    fragment_index: int | None = None,
    include_evidence: bool = True,
) -> tuple[str, list[PatternInstruction], list[dict[str, object]], dict[str, object]]:
    """Recover source and typed graph/IR from AC-referenced verifier programs."""
    from yaradec.patterns.graph import (
        build_pattern_graph,
        concat_patterns,
        normalize_pattern,
        reduce_compiler_graph,
    )

    forward_program = decode_program(arena, forward_offset)
    forward_graph = build_pattern_graph(
        forward_program,
        direction="forward",
        flags=flags,
        fragment_index=fragment_index,
    )
    expressions = []
    graphs = []
    programs: list[PatternInstruction] = []
    if backward_offset is not None:
        backward_program = decode_program(arena, backward_offset)
        backward_graph = build_pattern_graph(
            backward_program,
            direction="backward",
            flags=flags,
            fragment_index=fragment_index,
        )
        expressions.append(reduce_compiler_graph(backward_graph))
        if include_evidence:
            graphs.append(backward_graph.to_dict())
        programs.extend(backward_program)
    expressions.append(reduce_compiler_graph(forward_graph))
    if include_evidence:
        graphs.append(forward_graph.to_dict())
    programs.extend(forward_program)
    root = normalize_pattern(concat_patterns(*expressions))
    return render_pattern_ir(root, kind=kind, flags=flags), programs, graphs, root.to_dict()


def render_pattern_ir(node: object, *, kind: str, flags: int = 0) -> str:
    from yaradec.patterns.graph import PatternExpr

    if not isinstance(node, PatternExpr):
        raise TypeError("pattern IR root must be PatternExpr")
    body = _render_pattern_node(node, kind=kind)
    if kind == "hex":
        return "{ " + body + " }"
    suffix = "s" if flags & STRING_FLAGS_DOT_ALL else ""
    return "/" + body + "/" + suffix


def _render_pattern_node(node: object, *, kind: str) -> str:
    from yaradec.patterns.graph import PatternExpr

    if not isinstance(node, PatternExpr):
        raise TypeError("pattern IR node must be PatternExpr")
    if node.kind == "empty":
        return ""
    if node.kind == "instruction" and node.instruction is not None:
        return _hex_piece(node.instruction) if kind == "hex" else _regex_piece(node.instruction)
    if node.kind == "concat":
        separator = " " if kind == "hex" else ""
        return separator.join(_render_pattern_node(item, kind=kind) for item in node.children)
    if node.kind == "alternation":
        pieces = [_render_pattern_node(item, kind=kind) for item in node.children]
        return "( " + " | ".join(pieces) + " )" if kind == "hex" else "(" + "|".join(pieces) + ")"
    if node.kind == "repeat" and len(node.children) == 1:
        child = node.children[0]
        rendered = _render_pattern_node(child, kind=kind)
        if kind == "hex":
            raise UnsupportedConstruct("general repetition has no canonical hex form")
        if child.kind not in {"instruction"}:
            rendered = "(" + rendered + ")"
        minimum = node.minimum
        maximum = node.maximum
        if minimum == 0 and maximum is None:
            quantifier = "*"
        elif minimum == 1 and maximum is None:
            quantifier = "+"
        elif minimum == 0 and maximum == 1:
            quantifier = "?"
        elif minimum is not None and maximum is not None:
            quantifier = f"{{{minimum},{maximum}}}"
        else:
            raise UnsupportedConstruct("pattern repetition bounds are incomplete")
        return rendered + quantifier + ("" if node.greedy else "?")
    raise UnsupportedConstruct(f"pattern IR node {node.kind} is not renderable")


def _re_code_anchors(arena: ArenaFile) -> list[int]:
    """Instruction offsets the compiler stored as forward or backward code."""
    pool = arena.section(AC_STATE_MATCHES_POOL).data
    if len(pool) % 40:
        return []
    anchors: set[int] = set()
    limit = len(arena.section(RE_CODE).data)
    for base in range(0, len(pool), 40):
        for relative in (8, 16):
            ref = read_ref(pool, base + relative)
            if ref.buffer_id == RE_CODE and 0 <= ref.offset < limit:
                anchors.add(ref.offset)
    return sorted(anchors)


def _program_contains(program: list[PatternInstruction], offset: int) -> bool:
    return any(item.offset == offset for item in program)


def _graph_accepts(program: list[PatternInstruction]) -> bool:
    from yaradec.patterns.graph import build_pattern_graph

    try:
        build_pattern_graph(program, direction="forward")
    except DecodeError:
        return False
    return True


def _resync_program(
    arena: ArenaFile,
    data: bytes,
    cursor: int,
    anchors: list[int],
    anchor_index: int,
) -> list[PatternInstruction] | None:
    """Find the next compiler program after a non-instruction gap.

    YARA 4.5.2 and 4.5.8 emit each regexp as forward code, a MATCH, then
    backward code and a MATCH. A short run of non-opcode bytes can sit between
    those programs. The bytes are not instructions and are not discarded from
    inside a program: the next accepted start is the earliest opcode from which
    decoding reaches an Aho-Corasick code pointer and every control target
    lands on an instruction.
    """
    while anchor_index < len(anchors) and anchors[anchor_index] < cursor:
        anchor_index += 1
    if anchor_index >= len(anchors):
        return None
    anchor = anchors[anchor_index]
    for pos in range(cursor, anchor + 1):
        if data[pos] not in _OPS:
            continue
        try:
            program = decode_program(arena, pos)
        except DecodeError:
            continue
        if _program_contains(program, anchor) and _graph_accepts(program):
            return program
    return None


def _instruction_program_starts(arena: ArenaFile) -> dict[int, int]:
    """Map each pattern-instruction offset to its compiler program start.

    Built once. An atom pointer often lands inside one branch of an
    alternation. The branch's sibling instructions are reachable from the
    program's first opcode, which may be a split a few bytes earlier, and
    unreachable from the atom itself.
    """
    data = arena.section(RE_CODE).data
    anchors = _re_code_anchors(arena)
    starts: dict[int, int] = {}
    cursor = 0
    anchor_index = 0
    while cursor < len(data):
        try:
            program = decode_program(arena, cursor)
        except DecodeError:
            recovered = _resync_program(arena, data, cursor, anchors, anchor_index)
            if recovered is None:
                break
            program = recovered
        for item in program:
            starts[item.offset] = program[0].offset
        nxt = program[-1].offset + 1
        if nxt <= cursor:
            break
        cursor = nxt
        while anchor_index < len(anchors) and anchors[anchor_index] < cursor:
            anchor_index += 1
    return starts


def _expand_control_start(
    arena: ArenaFile, referenced: int, program_starts: dict[int, int] | None = None
) -> int:
    """Find the compiler-emitted program containing an AC-local entry point.

    RE_CODE is a concatenation of MATCH-terminated programs. Scanning arbitrary
    byte offsets can mistake operand bytes for opcodes and synthesize invalid
    split targets. Walk only compiler program boundaries instead.
    """
    if program_starts is None:
        program_starts = _instruction_program_starts(arena)
    return program_starts.get(referenced, referenced)


def decode_program(arena: ArenaFile, offset: int) -> list[PatternInstruction]:
    data = arena.section(RE_CODE).data
    if offset < 0 or offset >= len(data):
        raise DecodeError(f"pattern program offset {offset} is outside RE_CODE")
    instructions = []
    cursor = offset
    while cursor < len(data):
        opcode = data[cursor]
        spec = _OPS.get(opcode)
        if spec is None:
            raise DecodeError(f"unknown pattern opcode 0x{opcode:02x} at {cursor}")
        name, width = spec
        end = cursor + 1 + width
        if end > len(data):
            raise DecodeError(f"truncated {name} at {cursor}")
        instructions.append(PatternInstruction(cursor, opcode, name, data[cursor + 1 : end]))
        cursor = end
        if name == "MATCH":
            return instructions
        if len(instructions) > 10000:
            raise DecodeError("pattern instruction limit exceeded")
    raise DecodeError("pattern program has no MATCH terminator")


def render_linear_pattern(
    instructions: list[PatternInstruction],
    *,
    kind: str,
) -> str:
    if any(
        item.name.startswith(("SPLIT", "JUMP", "REPEAT_START", "REPEAT_END"))
        for item in instructions
    ):
        if kind == "regex":
            return "/" + _simple_alternation(instructions) + "/"
        raise UnsupportedConstruct("pattern control-flow graph is not in the linear subset")
    pieces = []
    for item in instructions:
        if item.name == "MATCH":
            break
        pieces.append(_hex_piece(item) if kind == "hex" else _regex_piece(item))
    if kind == "hex":
        return "{ " + " ".join(pieces) + " }"
    return "/" + "".join(pieces) + "/"


def render_literal_pattern(payload: bytes, *, kind: str) -> str:
    if kind == "hex":
        return "{ " + " ".join(f"{value:02X}" for value in payload) + " }"
    return "/" + "".join(_regex_byte(value) for value in payload) + "/"


def _hex_piece(item: PatternInstruction) -> str:
    if item.name == "LITERAL":
        return f"{item.operand[0]:02X}"
    if item.name == "ANY":
        return "??"
    if item.name == "MASKED_LITERAL":
        value, mask = item.operand
        if mask == 0xF0:
            return f"{value >> 4:X}?"
        if mask == 0x0F:
            return f"?{value & 0x0F:X}"
        if mask == 0x00:
            return "??"
        raise UnsupportedConstruct(f"hex mask 0x{mask:02x} has no supported canonical form")
    if item.name == "NOT_LITERAL":
        return f"~{item.operand[0]:02X}"
    if item.name == "MASKED_NOT_LITERAL":
        value, mask = item.operand
        if mask == 0xF0:
            return f"~{value >> 4:X}?"
        if mask == 0x0F:
            return f"~?{value & 0x0F:X}"
        raise UnsupportedConstruct(
            f"negated hex mask 0x{mask:02x} has no supported canonical form"
        )
    if item.name.startswith("REPEAT_ANY"):
        minimum, maximum = struct.unpack("<hh", item.operand)
        return f"[{minimum}-{maximum}]" if minimum != maximum else f"[{minimum}]"
    raise UnsupportedConstruct(f"{item.name} is not supported in canonical hex patterns")


def _regex_piece(item: PatternInstruction) -> str:
    if item.name == "LITERAL":
        return _regex_byte(item.operand[0])
    if item.name == "ANY":
        return "."
    if item.name == "ANCHOR_START":
        return "^"
    if item.name == "ANCHOR_END":
        return "$"
    if item.name == "WORD_CHAR":
        return r"\w"
    if item.name == "NON_WORD_CHAR":
        return r"\W"
    if item.name == "SPACE":
        return r"\s"
    if item.name == "NON_SPACE":
        return r"\S"
    if item.name == "DIGIT":
        return r"\d"
    if item.name == "NON_DIGIT":
        return r"\D"
    if item.name == "WORD_BOUNDARY":
        return r"\b"
    if item.name == "NON_WORD_BOUNDARY":
        return r"\B"
    if item.name == "CLASS":
        return _regex_class(item.operand)
    if item.name.startswith("REPEAT_ANY"):
        minimum, maximum = struct.unpack("<hh", item.operand)
        suffix = "?" if item.name.endswith("UNGREEDY") else ""
        return f".{{{minimum},{maximum}}}{suffix}"
    raise UnsupportedConstruct(f"{item.name} is not supported in canonical regex patterns")


def _simple_alternation(instructions: list[PatternInstruction]) -> str:
    first = instructions[0]
    if first.name not in {"SPLIT_A", "SPLIT_B"} or len(first.operand) != 3:
        raise UnsupportedConstruct("regex control flow is not a simple alternation")
    branch_offset = struct.unpack("<h", first.operand[1:])[0]
    branch_two_offset = first.offset + branch_offset
    branch_two = next(
        (index for index, item in enumerate(instructions) if item.offset == branch_two_offset),
        None,
    )
    if branch_two is None or branch_two < 2:
        raise UnsupportedConstruct("alternation branch target is invalid")
    jump = instructions[branch_two - 1]
    if jump.name != "JUMP" or len(jump.operand) != 2:
        raise UnsupportedConstruct("alternation first branch has no exit jump")
    end_offset = jump.offset + struct.unpack("<h", jump.operand)[0]
    match_index = next(
        (index for index, item in enumerate(instructions) if item.offset == end_offset),
        None,
    )
    if match_index is None or instructions[match_index].name != "MATCH":
        raise UnsupportedConstruct("alternation exit does not target MATCH")
    left = "".join(_regex_piece(item) for item in instructions[1 : branch_two - 1])
    right = "".join(_regex_piece(item) for item in instructions[branch_two:match_index])
    if not left or not right:
        raise UnsupportedConstruct("empty alternation branch is outside the supported subset")
    return f"({left}|{right})"


def _regex_byte(value: int) -> str:
    char = chr(value)
    if 0x20 <= value < 0x7F:
        return "\\" + char if char in r"/\\.^$|?*+()[]{}" else char
    return f"\\x{value:02x}"


def _regex_class(operand: bytes) -> str:
    negated = bool(operand[0])
    values = [value for value in range(256) if operand[1 + value // 8] & (1 << (value % 8))]
    if not values:
        raise UnsupportedConstruct("empty character class is not supported")
    pieces = []
    index = 0
    while index < len(values):
        end = index
        while end + 1 < len(values) and values[end + 1] == values[end] + 1:
            end += 1
        if end - index >= 2:
            pieces.append(f"{_class_byte(values[index])}-{_class_byte(values[end])}")
        else:
            pieces.extend(_class_byte(value) for value in values[index : end + 1])
        index = end + 1
    return "[" + ("^" if negated else "") + "".join(pieces) + "]"


def _class_byte(value: int) -> str:
    char = chr(value)
    if 0x20 <= value < 0x7F:
        return "\\" + char if char in r"/\\]-^" else char
    return f"\\x{value:02x}"
