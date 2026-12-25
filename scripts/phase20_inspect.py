# ruff: noqa: E501
"""Print structural difference kinds for the non-exact Mailstrix rules. No pattern text."""

from __future__ import annotations

import json
import struct
import sys
from pathlib import Path

sys.path.insert(0, "src")

from yaradec.binary.parser import parse_compiled_file
from yaradec.binary.structures import decode_ruleset
from yaradec.disassembler.decoder import disassemble
from yaradec.limits import LARGE_ARTIFACT
from yaradec.verification import ruleset_diff as diff

ORIGINAL = Path(
    "build/phase16/public-artifacts/objects/sha256/f4/"
    "f4a8624adcff972e6695672196d3c58c78595527685ea22e5a27402234522700"
)
CANDIDATE = Path("build/phase19_2/recompiled.yarc")


def load(path: Path):
    data = path.read_bytes()
    arena = parse_compiled_file(
        data,
        max_file_bytes=LARGE_ARTIFACT.max_file_bytes,
        max_relocations=LARGE_ARTIFACT.max_relocations,
    )
    return arena, decode_ruleset(arena, retain_pattern_evidence=False)


def main() -> None:
    wanted = {
        (row["namespace"], row["rule"])
        for row in map(json.loads, Path("build/phase20/rule-status.jsonl").read_text().splitlines())
        if row["status"] == "matching_relevant_discrepancy"
    }
    left_arena, left = load(ORIGINAL)
    right_arena, right = load(CANDIDATE)
    diff._ARENAS[id(left)] = left_arena
    diff._ARENAS[id(right)] = right_arena
    left_bodies = diff._bodies(disassemble(left_arena, max_instructions=4_000_000))
    right_bodies = diff._bodies(disassemble(right_arena, max_instructions=4_000_000))
    left_rules = diff._by_index(left)
    right_rules = diff._by_index(right)
    left_hash = diff._program_hashes(left_arena)
    right_hash = diff._program_hashes(right_arena)
    left_programs = diff.pattern_program_candidates(left_arena)
    right_programs = diff.pattern_program_candidates(right_arena)
    right_group = diff._group(right)
    for rule in left.rules:
        key = (rule.namespace, rule.identifier)
        if key not in wanted:
            continue
        other = right_group[key][0]
        left_body = left_bodies[rule.index]
        right_body = right_bodies[other.index]
        if left_body is None or right_body is None:
            print(key, "no body")
            continue
        left_norm = [diff._operand(item, left_body[0].offset, left, left_rules) for item in left_body]
        right_norm = [diff._operand(item, right_body[0].offset, right, right_rules) for item in right_body]
        if left_norm != right_norm:
            limit = min(len(left_norm), len(right_norm))
            for index in range(limit):
                if left_norm[index] != right_norm[index]:
                    print(
                        key[1],
                        "len",
                        len(left_norm),
                        len(right_norm),
                        "at",
                        index,
                        _kind(left_norm[index]),
                        _kind(right_norm[index]),
                        _detail(left_norm[index], right_norm[index]),
                    )
                    if _kind(left_norm[index]).endswith(":string"):
                        print("   ", _string_delta(left_norm[index][1], right_norm[index][1]))
                        print("   pushes", _pushes(left_norm), "||", _pushes(right_norm))
                        print("   opcodes", [item[0] for item in left_norm])
                    break
            else:
                print(key[1], "length", len(left_norm), len(right_norm))
        else:
            print(key[1], "condition-equal")
        for index, (left_string, right_string) in enumerate(zip(rule.strings, other.strings, strict=False)):
            if left_hash.get(left_string.index) != right_hash.get(right_string.index) or left_string.flags != right_string.flags:
                print(
                    " ",
                    key[1],
                    "string",
                    index,
                    left_string.identifier,
                    hex(left_string.flags),
                    hex(right_string.flags),
                    "program",
                    left_hash.get(left_string.index) == right_hash.get(right_string.index),
                    "payload_len",
                    len(left_string.payload),
                    len(right_string.payload),
                )
                left_refs = left_programs.get(left_string.index, [])
                right_refs = right_programs.get(right_string.index, [])
                print("   programs", len(left_refs), len(right_refs))
                for ref_index, (left_ref, right_ref) in enumerate(zip(left_refs, right_refs, strict=False)):
                    forward = _program_kind(left_arena, left_ref.forward_offset, right_arena, right_ref.forward_offset)
                    backward = "none"
                    if left_ref.backward_offset is not None or right_ref.backward_offset is not None:
                        if left_ref.backward_offset is None or right_ref.backward_offset is None:
                            backward = "one-sided"
                        else:
                            backward = _program_kind(left_arena, left_ref.backward_offset, right_arena, right_ref.backward_offset)
                    print("   ref", ref_index, "forward", forward, "backward", backward)
                if not right_refs and left_refs and right_string.payload:
                    print("   literal_automaton_equals_payload", _literals_equal(left_arena, left_refs[0].forward_offset, right_string.payload))
                    backward = left_refs[0].backward_offset
                    print("   backward_offset", backward is not None)
                    if backward is not None:
                        print("   backward_is_reversed_payload", _literals_equal(left_arena, backward, right_string.payload[::-1]))
                    print("   modifiers", left_string.modifiers, right_string.modifiers)
                    print("   chain", left_string.chain_gap_min, right_string.chain_gap_min, left_string.internal_fragment, right_string.internal_fragment)


def _kind(item: tuple[object, ...]) -> str:
    name = item[0]
    identity = item[1]
    if isinstance(identity, tuple):
        return f"{name}:{identity[0]}"
    return f"{name}:{type(identity).__name__}"


def _pushes(operands: list[tuple[object, ...]]) -> list[str]:
    found = []
    for item in operands:
        identity = item[1]
        if isinstance(identity, tuple) and identity and identity[0] == "string":
            found.append(f"{identity[2]}#{identity[3]}")
    return found


def _string_delta(left: object, right: object) -> str:
    if not isinstance(left, tuple) or not isinstance(right, tuple):
        return "not-tuples"
    slots = ("kind", "owner", "identifier", "ordinal", "flags")
    parts = []
    for index, name in enumerate(slots):
        if index >= len(left) or index >= len(right) or left[index] != right[index]:
            parts.append(f"{name} {left[index] if index < len(left) else '-'} -> {right[index] if index < len(right) else '-'}")
    return "; ".join(parts)


def _literals_equal(arena, start: int, payload: bytes) -> bool:
    data = arena.section(diff.RE_CODE).data
    collected = bytearray()
    offset = start
    while 0 <= offset < len(data):
        opcode = data[offset]
        spec = diff._OPS.get(opcode)
        if spec is None:
            return False
        name, width = spec
        operand = data[offset + 1 : offset + 1 + width]
        if name == "MATCH":
            return bytes(collected) == payload
        if name != "LITERAL":
            return False
        collected.append(operand[0])
        offset += 1 + width
    return False


def _program_kind(left_arena, left_start: int, right_arena, right_start: int) -> str:
    left = _nodes(left_arena, left_start)
    right = _nodes(right_arena, right_start)
    if len(left) != len(right):
        return f"structure count {len(left)} {len(right)} names {' '.join(item[0] for item in left)} || {' '.join(item[0] for item in right)}"
    literal = class_bits = masked = other = 0
    for (lname, loper), (rname, roper) in zip(left, right, strict=True):
        if lname == rname and loper == roper:
            continue
        if {lname, rname} == {"MASKED_LITERAL", "ANY"}:
            masked_oper = loper if lname == "MASKED_LITERAL" else roper
            if masked_oper == b"\x00\x00":
                masked += 1
                continue
        if lname == rname == "LITERAL" or lname == rname == "NOT_LITERAL":
            literal += 1
            continue
        if lname == rname == "CLASS" and loper[:1] == roper[:1]:
            class_bits += 1
            continue
        other += 1
    if other:
        return f"other literal={literal} class={class_bits} masked0={masked} other={other}"
    return f"literal={literal} class={class_bits} masked0={masked}"


def _nodes(arena, start: int) -> list[tuple[str, bytes]]:
    data = arena.section(diff.RE_CODE).data
    seen: dict[int, tuple[str, bytes]] = {}
    stack = [start]
    while stack:
        offset = stack.pop()
        if offset in seen or offset < 0 or offset >= len(data):
            continue
        opcode = data[offset]
        spec = diff._OPS.get(opcode)
        if spec is None:
            seen[offset] = (f"unknown:{opcode:02x}", b"")
            continue
        name, width = spec
        operand = data[offset + 1 : offset + 1 + width]
        nxt = offset + 1 + width
        seen[offset] = (name, operand)
        if name == "MATCH":
            continue
        if name == "JUMP":
            stack.append(offset + struct.unpack("<h", operand)[0])
            continue
        if name.startswith("SPLIT"):
            stack.append(nxt)
            stack.append(offset + struct.unpack("<h", operand[1:])[0])
            continue
        if name.startswith("REPEAT_START") or name.startswith("REPEAT_END"):
            stack.append(nxt)
            stack.append(offset + struct.unpack("<i", operand[4:8])[0])
            continue
        stack.append(nxt)
    return [seen[key] for key in sorted(seen)]


def _graph_delta(left_arena, left_start: int, right_arena, right_start: int) -> str:
    left = _walk(left_arena, left_start)
    right = _walk(right_arena, right_start)
    if len(left) != len(right):
        return f"node_count {len(left)} {len(right)} first_names {left[0][0] if left else '-'} {right[0][0] if right else '-'}"
    for index, (a, b) in enumerate(zip(left, right, strict=False)):
        if a[0] != b[0]:
            return f"opcode {index} {a[0]} vs {b[0]}"
        if a[1] != b[1]:
            return f"shape {index} {a[0]} {a[1]} vs {b[1]}"
    return "shape-equal"


def _walk(arena, start: int) -> list[tuple[str, str]]:
    data = arena.section(diff.RE_CODE).data
    seen: dict[int, tuple[str, str]] = {}
    stack = [start]
    while stack:
        offset = stack.pop()
        if offset in seen or offset < 0 or offset >= len(data):
            continue
        opcode = data[offset]
        spec = diff._OPS.get(opcode)
        if spec is None:
            seen[offset] = (f"unknown:{opcode:02x}", "")
            continue
        name, width = spec
        operand = data[offset + 1 : offset + 1 + width]
        nxt = offset + 1 + width
        seen[offset] = (name, _shape(name, operand))
        if name == "MATCH":
            continue
        if name == "JUMP":
            stack.append(offset + struct.unpack("<h", operand)[0])
            continue
        if name.startswith("SPLIT"):
            stack.append(nxt)
            stack.append(offset + struct.unpack("<h", operand[1:])[0])
            continue
        if name.startswith("REPEAT_START") or name.startswith("REPEAT_END"):
            stack.append(nxt)
            stack.append(offset + struct.unpack("<i", operand[4:8])[0])
            continue
        stack.append(nxt)
    return [seen[key] for key in sorted(seen)]


def _shape(name: str, operand: bytes) -> str:
    if name in {"LITERAL", "NOT_LITERAL"}:
        return "byte"
    if name.startswith("MASKED"):
        return "masked"
    if name == "CLASS":
        return f"class:{bin(int.from_bytes(operand[1:], 'little')).count('1')}:{operand[0]}"
    if name == "JUMP":
        return f"rel:{struct.unpack('<h', operand)[0]}"
    if name.startswith("SPLIT"):
        return f"split:{operand[0]}:{struct.unpack('<h', operand[1:])[0]}"
    if name.startswith("REPEAT_ANY"):
        return f"any:{struct.unpack('<HH', operand)[0]}:{struct.unpack('<HH', operand)[1]}"
    if name.startswith("REPEAT"):
        minimum, maximum, relative = struct.unpack("<HHi", operand)
        return f"repeat:{minimum}:{maximum}:{relative}"
    return f"op:{len(operand)}"


def _detail(left_item: tuple[object, ...], right_item: tuple[object, ...]) -> str:
    left = left_item[1]
    right = right_item[1]
    if isinstance(left, tuple) and isinstance(right, tuple) and left and right and left[0] == "unsupported_ref":
        return f"buffers {left[1]}:{left[2]} vs {right[1]}:{right[2]}"
    if isinstance(left, tuple) and isinstance(right, tuple) and left and right and left[0] == "string":
        slots = ("kind", "owner", "identifier", "ordinal", "flags")
        changed = [slots[index] for index, (a, b) in enumerate(zip(left, right, strict=False)) if a != b]
        return "string fields " + ",".join(changed)
    return "other"


if __name__ == "__main__":
    main()
