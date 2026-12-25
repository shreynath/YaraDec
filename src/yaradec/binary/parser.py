"""Parse a YARA 4.5.8 arena file without loading it in libyara."""

from __future__ import annotations

import array
import struct
import sys
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field

from yaradec.binary.format import (
    ARENA_FILE_VERSION,
    ARENA_REF_SIZE,
    COMPILED_SECTION_COUNT,
    HEADER_SIZE,
    MAGIC,
    MAX_ARENA_BUFFERS,
    NULL_BUFFER_ID,
    NULL_OFFSET,
    SECTION_ENTRY_SIZE,
    SECTION_NAMES,
)
from yaradec.errors import Cancelled, FormatError, ResourceLimit
from yaradec.limits import (
    HARD_MAX_FILE_BYTES,
    HARD_MAX_RELOCATIONS,
    MAX_FILE_BYTES,
    MAX_RELOCATIONS,
)


@dataclass(frozen=True)
class Section:
    index: int
    name: str
    offset: int
    size: int
    data: bytes


@dataclass(frozen=True)
class ArenaRef:
    buffer_id: int
    offset: int

    @property
    def is_null(self) -> bool:
        return self.buffer_id == NULL_BUFFER_ID and self.offset == NULL_OFFSET


@dataclass(frozen=True)
class Relocation:
    buffer_id: int
    offset: int
    file_offset: int


class RelocationTable:
    """Validated relocation tail stored as packed little-endian uint32 pairs.

    Entries are not materialized as Python objects until a caller iterates.
    Site membership for one buffer is built on demand and cached.
    """

    def __init__(self, pairs: array.array[int], tail_start: int) -> None:
        self._pairs = pairs
        self._tail_start = tail_start
        self._sites: dict[int, set[int]] = {}

    def __len__(self) -> int:
        return len(self._pairs) // 2

    def __iter__(self) -> Iterator[Relocation]:
        pairs = self._pairs
        start = self._tail_start
        for index in range(0, len(pairs), 2):
            yield Relocation(
                int(pairs[index]),
                int(pairs[index + 1]),
                start + (index // 2) * ARENA_REF_SIZE,
            )

    def __eq__(self, other: object) -> bool:
        if isinstance(other, RelocationTable):
            return self._pairs == other._pairs and self._tail_start == other._tail_start
        if isinstance(other, list):
            return list(self) == other
        return NotImplemented

    def sites(self, buffer_id: int) -> set[int]:
        cached = self._sites.get(buffer_id)
        if cached is not None:
            return cached
        found: set[int] = set()
        pairs = self._pairs
        for index in range(0, len(pairs), 2):
            if int(pairs[index]) == buffer_id:
                found.add(int(pairs[index + 1]))
        self._sites[buffer_id] = found
        return found

    def has_duplicate_sites(self) -> bool:
        seen: set[int] = set()
        pairs = self._pairs
        for index in range(0, len(pairs), 2):
            key = (int(pairs[index]) << 32) | int(pairs[index + 1])
            if key in seen:
                return True
            seen.add(key)
        return False


@dataclass
class ArenaFile:
    version: int
    sections: list[Section]
    relocations: RelocationTable
    data: bytes = field(repr=False)

    def section(self, index: int) -> Section:
        if index < 0 or index >= len(self.sections):
            raise FormatError(f"section index {index} is outside this file")
        return self.sections[index]

    def reloc_sites(self, buffer_id: int) -> set[int]:
        return self.relocations.sites(buffer_id)


def _ceiling(value: int, hard: int, label: str) -> int:
    if type(value) is not int or value <= 0 or value > hard:
        raise ValueError(f"{label} {value} exceeds hard limit {hard}")
    return value


def parse_arena_file(
    data: bytes,
    *,
    max_file_bytes: int = MAX_FILE_BYTES,
    max_relocations: int = MAX_RELOCATIONS,
    on_progress: Callable[[int, int], None] | None = None,
    should_cancel: Callable[[], bool] | None = None,
) -> ArenaFile:
    """Parse any well-formed arena file with version 21 and at most 16 buffers."""
    max_file_bytes = _ceiling(max_file_bytes, HARD_MAX_FILE_BYTES, "file limit")
    max_relocations = _ceiling(max_relocations, HARD_MAX_RELOCATIONS, "relocation limit")
    if len(data) > max_file_bytes:
        raise ResourceLimit(f"file is {len(data)} bytes; limit is {max_file_bytes}")
    if len(data) < HEADER_SIZE:
        raise FormatError("truncated header")

    magic, version, count = struct.unpack_from("<4sBB", data, 0)
    if magic != MAGIC:
        raise FormatError(f"bad magic {magic!r}; expected {MAGIC!r}")
    if version != ARENA_FILE_VERSION:
        raise FormatError(
            f"unsupported arena version {version}; this tool accepts version {ARENA_FILE_VERSION}"
        )
    if count == 0 or count > MAX_ARENA_BUFFERS:
        raise FormatError(f"invalid buffer count {count}")

    table_end = HEADER_SIZE + count * SECTION_ENTRY_SIZE
    if len(data) < table_end:
        raise FormatError("truncated section table")

    sections: list[Section] = []
    cursor = table_end
    for index in range(count):
        offset, size = struct.unpack_from("<QI", data, HEADER_SIZE + index * SECTION_ENTRY_SIZE)
        if offset != cursor:
            raise FormatError(
                f"section {index} offset {offset} breaks the canonical contiguous layout "
                f"(expected {cursor})"
            )
        end = offset + size
        if end < offset or end > len(data):
            raise FormatError(f"section {index} range {offset}:{end} is outside the file")
        name = SECTION_NAMES[index] if index < len(SECTION_NAMES) else f"BUFFER_{index}"
        sections.append(Section(index, name, offset, size, data[offset:end]))
        cursor = end

    tail = data[cursor:]
    if len(tail) % ARENA_REF_SIZE != 0:
        raise FormatError("relocation tail is not a multiple of 8 bytes")
    reloc_count = len(tail) // ARENA_REF_SIZE
    if reloc_count > max_relocations:
        raise ResourceLimit(f"relocation count {reloc_count} exceeds {max_relocations}")
    relocations = _decode_relocations(
        tail,
        cursor,
        reloc_count,
        count,
        sections,
        on_progress=on_progress,
        should_cancel=should_cancel,
    )

    return ArenaFile(version=version, sections=sections, relocations=relocations, data=data)


def parse_compiled_file(
    data: bytes,
    *,
    max_file_bytes: int = MAX_FILE_BYTES,
    max_relocations: int = MAX_RELOCATIONS,
    on_progress: Callable[[int, int], None] | None = None,
    should_cancel: Callable[[], bool] | None = None,
) -> ArenaFile:
    """Parse a compiler arena: version 21 and exactly 12 sections."""
    if len(data) < HEADER_SIZE:
        raise FormatError("truncated header")
    count = data[5]
    if count != COMPILED_SECTION_COUNT:
        raise FormatError(
            f"unexpected section count {count}; YARA 4.5.8 compiler arenas have "
            f"{COMPILED_SECTION_COUNT} sections"
        )
    arena = parse_arena_file(
        data,
        max_file_bytes=max_file_bytes,
        max_relocations=max_relocations,
        on_progress=on_progress,
        should_cancel=should_cancel,
    )
    if len(arena.sections) != COMPILED_SECTION_COUNT:
        raise FormatError(f"unexpected section count {len(arena.sections)}")
    return arena


def read_ref(data: bytes, offset: int) -> ArenaRef:
    if offset < 0 or offset + ARENA_REF_SIZE > len(data):
        raise FormatError(f"arena reference at {offset} is out of range")
    buffer_id, ref_offset = struct.unpack_from("<II", data, offset)
    return ArenaRef(buffer_id, ref_offset)


def resolve_bytes(arena: ArenaFile, ref: ArenaRef, length: int) -> bytes:
    if ref.is_null:
        raise FormatError("cannot resolve a null reference")
    if ref.buffer_id >= len(arena.sections):
        raise FormatError(f"reference buffer {ref.buffer_id} is out of range")
    section = arena.sections[ref.buffer_id]
    if length < 0 or ref.offset > section.size or length > section.size - ref.offset:
        raise FormatError(
            f"reference {ref.buffer_id}:{ref.offset} length {length} exceeds section "
            f"size {section.size}"
        )
    return section.data[ref.offset : ref.offset + length]


def read_c_string(arena: ArenaFile, ref: ArenaRef, *, limit: int) -> str:
    if ref.is_null:
        raise FormatError("null string reference")
    if ref.buffer_id >= len(arena.sections):
        raise FormatError(f"string reference buffer {ref.buffer_id} is out of range")
    blob = arena.sections[ref.buffer_id].data
    if ref.offset > len(blob):
        raise FormatError("string reference offset is outside its section")
    end = blob.find(b"\x00", ref.offset)
    if end < 0:
        raise FormatError("unterminated string in arena")
    raw = blob[ref.offset : end]
    if len(raw) > limit:
        raise FormatError(f"string length {len(raw)} exceeds {limit}")
    return raw.decode("utf-8", errors="surrogateescape")


def read_sized_string(arena: ArenaFile, ref: ArenaRef, *, limit: int) -> tuple[bytes, int]:
    """Read a packed SIZED_STRING: uint32 length, uint32 flags, bytes, NUL."""
    header = resolve_bytes(arena, ref, 8)
    length, flags = struct.unpack_from("<II", header, 0)
    if length > limit:
        raise FormatError(f"sized string length {length} exceeds {limit}")
    # Header is 8 bytes. The following `length` bytes are the payload, then a NUL.
    payload_and_nul = resolve_bytes(arena, ArenaRef(ref.buffer_id, ref.offset + 8), length + 1)
    if payload_and_nul[length] != 0:
        raise FormatError("sized string is missing its terminating NUL")
    return payload_and_nul[:length], flags


def _decode_relocations(
    tail: bytes,
    tail_start: int,
    reloc_count: int,
    buffer_count: int,
    sections: list[Section],
    *,
    on_progress: Callable[[int, int], None] | None,
    should_cancel: Callable[[], bool] | None,
) -> RelocationTable:
    """Validate relocation sites in chunks and keep them in a compact array."""
    pairs: array.array[int] = array.array("I")
    if sys.byteorder == "little":
        pairs.frombytes(tail)
    else:
        pairs.extend(struct.unpack(f"<{reloc_count * 2}I", tail))
    sizes = [section.size for section in sections]
    blobs = [section.data for section in sections]
    chunk = 65_536
    for start in range(0, reloc_count, chunk):
        if should_cancel is not None and should_cancel():
            raise Cancelled("relocation scan cancelled")
        stop = min(reloc_count, start + chunk)
        for index in range(start, stop):
            buffer_id = int(pairs[index * 2])
            site = int(pairs[index * 2 + 1])
            if buffer_id >= buffer_count:
                raise FormatError(f"relocation {index} buffer {buffer_id} is out of range")
            size = sizes[buffer_id]
            if site > size or size - site < ARENA_REF_SIZE:
                raise FormatError(
                    f"relocation {index} site {buffer_id}:{site} is outside section "
                    f"of size {size}"
                )
            ref_buffer, ref_offset = struct.unpack_from("<II", blobs[buffer_id], site)
            if ref_buffer == NULL_BUFFER_ID and ref_offset == NULL_OFFSET:
                continue
            if ref_buffer >= buffer_count:
                raise FormatError(
                    f"relocated reference at {buffer_id}:{site} points at buffer {ref_buffer}"
                )
            if ref_offset > sizes[ref_buffer]:
                raise FormatError(
                    f"relocated reference at {buffer_id}:{site} points at "
                    f"{ref_buffer}:{ref_offset}, past size {sizes[ref_buffer]}"
                )
        if on_progress is not None:
            on_progress(stop, reloc_count)
    return RelocationTable(pairs, tail_start)


