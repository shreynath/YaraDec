"""Parser rejection tests. These files are synthetic, not compiler output."""

from __future__ import annotations

import struct

import pytest

from tests.helpers import arena_file, empty_compiler_file
from yaradec.binary.format import COMPILED_SECTION_COUNT
from yaradec.binary.parser import parse_arena_file, parse_compiled_file
from yaradec.errors import FormatError


def test_empty_compiler_layout_parses() -> None:
    arena = parse_compiled_file(empty_compiler_file())
    assert arena.version == 21
    assert len(arena.sections) == COMPILED_SECTION_COUNT
    assert arena.sections[7].size == 0
    assert arena.relocations == []


def test_truncated_header() -> None:
    with pytest.raises(FormatError, match="truncated header"):
        parse_compiled_file(b"YARA")


def test_bad_magic() -> None:
    data = bytearray(empty_compiler_file())
    data[0:4] = b"XXXX"
    with pytest.raises(FormatError, match="bad magic"):
        parse_compiled_file(bytes(data))


def test_unsupported_version() -> None:
    data = bytearray(empty_compiler_file())
    data[4] = 20
    with pytest.raises(FormatError, match="unsupported arena version"):
        parse_compiled_file(bytes(data))


def test_unexpected_section_count() -> None:
    data = arena_file([b"\x00" * 12])
    with pytest.raises(FormatError, match="unexpected section count"):
        parse_compiled_file(data)


def test_truncated_section_table() -> None:
    data = struct.pack("<4sBB", b"YARA", 21, 12)
    with pytest.raises(FormatError, match="truncated section table"):
        parse_arena_file(data)


def test_section_past_end() -> None:
    data = bytearray(empty_compiler_file())
    # First section entry starts at offset 6. Claim a huge size.
    struct.pack_into("<QI", data, 6, 150, 10_000_000)
    with pytest.raises(FormatError, match="outside the file|contiguous"):
        parse_compiled_file(bytes(data))


def test_gap_between_sections_is_rejected() -> None:
    sections = [b"\x00"] * COMPILED_SECTION_COUNT
    data = bytearray(arena_file(sections))
    # Shift the second section entry forward by one without moving bytes.
    offset, size = struct.unpack_from("<QI", data, 6 + 12)
    struct.pack_into("<QI", data, 6 + 12, offset + 1, size)
    with pytest.raises(FormatError, match="contiguous"):
        parse_arena_file(bytes(data))


def test_relocation_past_section() -> None:
    data = empty_compiler_file()
    broken = data + struct.pack("<II", 6, 0)
    with pytest.raises(FormatError, match="relocation"):
        parse_compiled_file(broken)


def test_null_relocation_is_accepted() -> None:
    sections = [b""] * COMPILED_SECTION_COUNT
    sections[5] = b"\xff" * 8
    sections[11] = struct.pack("<III", 0, 0, 0)
    data = arena_file(sections, relocations=[(5, 0)])
    arena = parse_compiled_file(data)
    assert len(arena.relocations) == 1


def test_file_size_limit() -> None:
    with pytest.raises(FormatError, match="limit"):
        parse_arena_file(empty_compiler_file(), max_file_bytes=10)
