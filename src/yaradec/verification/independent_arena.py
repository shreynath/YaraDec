#!/usr/bin/env python3
"""Minimal clean-room checker for selected YARA 4.5.8 arena invariants.

This intentionally does not import yaradec or reuse its parser, disassembler,
IR, or canonicalizer. Constants were transcribed from pinned upstream 4.5.8
arena.h, types.h, and exec.h.
"""

from __future__ import annotations

import argparse
import array
import hashlib
import json
import struct
import sys
from pathlib import Path
from typing import Any

MAGIC = b"YARA"
VERSION = 21
SECTION_COUNT = 12
HEADER_SIZE = 6
ENTRY_SIZE = 12
REF_SIZE = 8
MAX_FILE_SIZE = 1024 * 1024 * 1024
MAX_RELOCATIONS = 8_000_000
NULL_REF = (0xFFFFFFFF, 0xFFFFFFFF)

NAMESPACES = 0
RULES = 1
STRINGS = 3
CODE = 6
SUMMARY = 11

VALID_OPCODES = {
    *range(1, 39),
    40,
    41,
    42,
    44,
    45,
    47,
    48,
    49,
    50,
    51,
    52,
    *range(53, 80),
    *range(100, 111),
    *range(120, 131),
    *range(140, 146),
    *range(240, 252),
    254,
    255,
}
WIDTH_9 = {11, 13, 15, 16, 18, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 41, 74}
WIDTH_5 = {44, 45, 47, 48, 49, 50, 51, 52, 61, 62, 65}
JUMPS = {44, 45, 47, 48, 49, 50, 51, 52, 61, 62}


class CheckError(Exception):
    pass


def _ref(
    data: bytes,
    sections: list[tuple[int, int]],
    section: int,
    offset: int,
) -> tuple[int, int]:
    base, size = sections[section]
    if offset < 0 or offset + REF_SIZE > size:
        raise CheckError(f"reference field {section}:{offset} is outside its section")
    return struct.unpack_from("<II", data, base + offset)


def _cstring(data: bytes, sections: list[tuple[int, int]], reference: tuple[int, int]) -> str:
    buffer_id, offset = reference
    if reference == NULL_REF or buffer_id >= len(sections):
        raise CheckError("required string reference is null or invalid")
    base, size = sections[buffer_id]
    if offset >= size:
        raise CheckError("string reference is outside its target section")
    end = data.find(b"\x00", base + offset, base + size)
    if end < 0:
        raise CheckError("referenced string is not null-terminated")
    return data[base + offset : end].decode("utf-8", errors="surrogateescape")


def check(path: Path, *, detail: bool = False) -> dict[str, Any]:
    data = path.read_bytes()
    if len(data) > MAX_FILE_SIZE:
        raise CheckError("file exceeds the independent 1 GiB bound")
    if len(data) < HEADER_SIZE:
        raise CheckError("truncated arena header")
    magic, version, count = struct.unpack_from("<4sBB", data)
    if magic != MAGIC or version != VERSION or count != SECTION_COUNT:
        raise CheckError("header does not identify a 12-section arena version 21")
    table_end = HEADER_SIZE + count * ENTRY_SIZE
    if table_end > len(data):
        raise CheckError("truncated section table")
    sections = []
    cursor = table_end
    for index in range(count):
        offset, size = struct.unpack_from("<QI", data, HEADER_SIZE + index * ENTRY_SIZE)
        if offset != cursor:
            raise CheckError(f"section {index} is not in canonical contiguous order")
        end = offset + size
        if end < offset or end > len(data):
            raise CheckError(f"section {index} extends outside the file")
        sections.append((offset, size))
        cursor = end
    if (len(data) - cursor) % REF_SIZE:
        raise CheckError("relocation tail is not 8-byte aligned")
    relocation_count = (len(data) - cursor) // REF_SIZE
    if relocation_count > MAX_RELOCATIONS:
        raise CheckError(f"relocation count {relocation_count} exceeds {MAX_RELOCATIONS}")
    pairs: array.array[int] = array.array("I")
    tail = data[cursor:]
    if sys.byteorder == "little":
        pairs.frombytes(tail)
    else:
        pairs.extend(struct.unpack(f"<{relocation_count * 2}I", tail))
    for index in range(relocation_count):
        buffer_id = int(pairs[index * 2])
        site = int(pairs[index * 2 + 1])
        if buffer_id >= count:
            raise CheckError(f"relocation {index} has an invalid source buffer")
        source_offset, source_size = sections[buffer_id]
        if site > source_size or source_size - site < REF_SIZE:
            raise CheckError(f"relocation {index} has an invalid source site")
        target = struct.unpack_from("<II", data, source_offset + site)
        if target != NULL_REF:
            target_id, target_offset = target
            if target_id >= count or target_offset > sections[target_id][1]:
                raise CheckError(f"relocation {index} has an invalid target")

    summary_offset, summary_size = sections[SUMMARY]
    if summary_size != 12:
        raise CheckError("summary section is not exactly 12 bytes")
    num_rules, num_strings, num_namespaces = struct.unpack_from("<III", data, summary_offset)
    if sections[NAMESPACES][1] != num_namespaces * 16:
        raise CheckError("namespace count disagrees with its section size")
    if sections[RULES][1] != (num_rules + 1) * 56:
        raise CheckError("rule count disagrees with its section size and null sentinel")
    if sections[STRINGS][1] != num_strings * 56:
        raise CheckError("string count disagrees with its section size")

    code_offset, code_size = sections[CODE]
    code = data[code_offset : code_offset + code_size]
    boundaries = []
    jumps = []
    position = 0
    while position < len(code):
        opcode = code[position]
        if opcode not in VALID_OPCODES:
            raise CheckError(f"unknown condition opcode 0x{opcode:02x} at {position}")
        boundaries.append(position)
        if opcode in WIDTH_9:
            width = 9
        elif opcode in WIDTH_5:
            width = 5
        elif opcode == 63:
            width = 2
        elif opcode == 64:
            width = 3
        else:
            width = 1
        if position + width > len(code):
            raise CheckError(f"truncated condition instruction at {position}")
        if opcode == 28:
            relative = struct.unpack_from("<i", code, position + 1)[0]
            jumps.append(position + relative)
        elif opcode in JUMPS:
            relative = struct.unpack_from("<i", code, position + 1)[0]
            jumps.append(position + relative)
        position += width
    starts = set(boundaries)
    invalid_jump = any(
        target < 0 or target > len(code) or (target != len(code) and target not in starts)
        for target in jumps
    )
    if invalid_jump:
        raise CheckError("condition jump does not target an instruction boundary")
    if not code or code[-1] != 255:
        raise CheckError("condition section does not end in OP_HALT")
    namespace_records = []
    for index in range(num_namespaces):
        namespace_records.append(
            _cstring(data, sections, _ref(data, sections, NAMESPACES, index * 16))
        )
    rule_records = []
    rules_base = sections[RULES][0]
    for index in range(num_rules):
        relative = index * 56
        flags, atoms, required, unused = struct.unpack_from("<iiII", data, rules_base + relative)
        namespace_ref = _ref(data, sections, RULES, relative + 48)
        rule_records.append(
            {
                "index": index,
                "identifier": _cstring(data, sections, _ref(data, sections, RULES, relative + 16)),
                "flags": flags,
                "num_atoms": atoms,
                "required_strings": required,
                "reserved": unused,
                "namespace_index": (
                    namespace_ref[1] // 16 if namespace_ref[0] == NAMESPACES else None
                ),
            }
        )
    string_records = []
    strings_base = sections[STRINGS][0]
    for index in range(num_strings):
        relative = index * 56
        flags, string_index = struct.unpack_from("<II", data, strings_base + relative)
        rule_index, length = struct.unpack_from("<Ii", data, strings_base + relative + 16)
        string_ref = _ref(data, sections, STRINGS, relative + 24)
        chained_ref = _ref(data, sections, STRINGS, relative + 32)
        gap_min, gap_max = struct.unpack_from("<ii", data, strings_base + relative + 40)
        payload_sha256 = None
        if string_ref != NULL_REF:
            target_id, target_offset = string_ref
            target_base, target_size = sections[target_id]
            if length < 0 or target_offset + length > target_size:
                raise CheckError("string payload reference or length is invalid")
            payload_sha256 = hashlib.sha256(
                data[target_base + target_offset : target_base + target_offset + length]
            ).hexdigest()
        string_records.append(
            {
                "record": index,
                "index": string_index,
                "identifier": _cstring(
                    data, sections, _ref(data, sections, STRINGS, relative + 48)
                ),
                "flags": flags,
                "rule_index": rule_index,
                "length": length,
                "chain_target": (chained_ref[1] // 56 if chained_ref[0] == STRINGS else None),
                "chain_gap_min": gap_min,
                "chain_gap_max": gap_max,
                "payload_sha256": payload_sha256,
            }
        )
    selected_structure = {
        "namespaces": namespace_records,
        "rules": rule_records,
        "strings": string_records,
        "condition_sha256": hashlib.sha256(code).hexdigest(),
    }
    result = {
        "schema": "yaradec.independent-arena-check/v1",
        "path": str(path),
        "sha256": hashlib.sha256(data).hexdigest(),
        "arena_version": version,
        "sections": count,
        "section_sizes": [size for _, size in sections],
        "relocations": relocation_count,
        "rules": num_rules,
        "strings": num_strings,
        "namespaces": num_namespaces,
        "condition_instructions": len(boundaries),
        "condition_sha256": hashlib.sha256(code).hexdigest(),
        "selected_structure_sha256": hashlib.sha256(
            json.dumps(selected_structure, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest(),
        "independence_scope": (
            "header, contiguous sections, relocation source/target bounds, summary counts, "
            "condition instruction widths, jump boundaries, terminal halt, rule identifiers "
            "and flags, namespace indexes, and selected string records"
        ),
    }
    if detail:
        result["selected_structure"] = selected_structure
    return result


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("path", type=Path)
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--detail", action="store_true")
    args = parser.parse_args()
    try:
        result = check(args.path, detail=args.detail)
    except (OSError, CheckError, struct.error) as exc:
        if args.json:
            print(json.dumps({"valid": False, "error": str(exc)}, sort_keys=True))
        else:
            print(f"invalid: {exc}")
        return 2
    result["valid"] = True
    print(json.dumps(result, indent=2 if args.json else None, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
