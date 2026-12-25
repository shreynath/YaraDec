"""Synthetic arena files for parser tests. These are not produced by yarac."""

from __future__ import annotations

import struct

from yaradec.binary.format import COMPILED_SECTION_COUNT, HEADER_SIZE, SECTION_ENTRY_SIZE


def arena_file(
    sections: list[bytes],
    *,
    version: int = 21,
    relocations: list[tuple[int, int]] | None = None,
) -> bytes:
    count = len(sections)
    header = struct.pack("<4sBB", b"YARA", version, count)
    cursor = HEADER_SIZE + count * SECTION_ENTRY_SIZE
    table = bytearray()
    body = bytearray()
    for section in sections:
        table += struct.pack("<QI", cursor, len(section))
        body += section
        cursor += len(section)
    tail = b"".join(
        struct.pack("<II", buffer_id, offset) for buffer_id, offset in (relocations or [])
    )
    return bytes(header + table + body + tail)


def empty_compiler_file(code: bytes = b"") -> bytes:
    sections = [b""] * COMPILED_SECTION_COUNT
    sections[11] = struct.pack("<III", 0, 0, 0)
    sections[6] = code
    return arena_file(sections)
