"""Decode compiler Aho-Corasick atom evidence for deterministic inversions."""

from __future__ import annotations

import struct
from collections import deque
from dataclasses import dataclass

from yaradec.binary.format import (
    AC_STATE_MATCHES_POOL,
    AC_STATE_MATCHES_TABLE,
    AC_TRANSITION_TABLE,
    SIZE_STRING,
    STRINGS,
)
from yaradec.binary.parser import ArenaFile, read_ref
from yaradec.errors import DecodeError

MAX_AC_STATES = 1_000_000
MAX_ATOM_BYTES = 8


@dataclass(frozen=True)
class ObservedAtom:
    data: bytes
    backtrack: int
    pool_index: int


def atoms_for_string(arena: ArenaFile, string_index: int) -> list[ObservedAtom]:
    """Return trie paths whose match lists reference one serialized string."""
    return atoms_for_strings(arena, {string_index}).get(string_index, [])


def atoms_for_strings(
    arena: ArenaFile, string_indices: set[int]
) -> dict[int, list[ObservedAtom]]:
    """Collect atoms for several strings in one bounded AC-trie traversal."""
    if not string_indices:
        return {}
    transition_blob = arena.section(AC_TRANSITION_TABLE).data
    match_blob = arena.section(AC_STATE_MATCHES_TABLE).data
    pool = arena.section(AC_STATE_MATCHES_POOL).data
    if len(transition_blob) % 4 or len(match_blob) % 4 or len(pool) % 40:
        raise DecodeError("Aho-Corasick table alignment is invalid")
    transition_count = len(transition_blob) // 4
    match_count = len(match_blob) // 4
    pending = deque([(0, b"")])
    seen = {0}
    observed: dict[int, set[ObservedAtom]] = {
        index: set() for index in string_indices
    }
    while pending:
        state, path = pending.popleft()
        match_head = (
            struct.unpack_from("<I", match_blob, state * 4)[0]
            if state < match_count
            else 0
        )
        if match_head:
            _collect_selected_matches(
                pool, match_head - 1, string_indices, path, observed
            )
        if len(path) >= MAX_ATOM_BYTES:
            continue
        for value in range(256):
            slot = state + value + 1
            if slot >= transition_count:
                continue
            transition = struct.unpack_from("<I", transition_blob, slot * 4)[0]
            if transition & 0x1FF != value + 1:
                continue
            next_state = transition >> 9
            if next_state in seen:
                continue
            seen.add(next_state)
            if len(seen) > MAX_AC_STATES:
                raise DecodeError("Aho-Corasick state limit exceeded")
            pending.append((next_state, path + bytes([value])))
    return {
        index: sorted(values, key=lambda item: (item.pool_index, item.data))
        for index, values in observed.items()
    }


def _collect_selected_matches(
    pool: bytes,
    first_index: int,
    string_indices: set[int],
    path: bytes,
    output: dict[int, set[ObservedAtom]],
) -> None:
    index = first_index
    seen: set[int] = set()
    while 0 <= index < len(pool) // 40:
        if index in seen:
            raise DecodeError("Aho-Corasick match list contains a cycle")
        seen.add(index)
        base = index * 40
        string_ref = read_ref(pool, base)
        if string_ref.buffer_id == STRINGS and string_ref.offset % SIZE_STRING == 0:
            string_index = string_ref.offset // SIZE_STRING
            if string_index in string_indices:
                backtrack = struct.unpack_from("<H", pool, base + 32)[0]
                output[string_index].add(ObservedAtom(path, backtrack, index))
        next_ref = read_ref(pool, base + 24)
        if next_ref.buffer_id != AC_STATE_MATCHES_POOL:
            break
        if next_ref.offset % 40:
            raise DecodeError("Aho-Corasick next-match reference is unaligned")
        index = next_ref.offset // 40


def _collect_matches(
    pool: bytes,
    first_index: int,
    string_index: int,
    path: bytes,
    output: set[ObservedAtom],
) -> None:
    index = first_index
    seen: set[int] = set()
    while 0 <= index < len(pool) // 40:
        if index in seen:
            raise DecodeError("Aho-Corasick match list contains a cycle")
        seen.add(index)
        base = index * 40
        string_ref = read_ref(pool, base)
        if (
            string_ref.buffer_id == STRINGS
            and string_ref.offset % SIZE_STRING == 0
            and string_ref.offset // SIZE_STRING == string_index
        ):
            backtrack = struct.unpack_from("<H", pool, base + 32)[0]
            output.add(ObservedAtom(path, backtrack, index))
        next_ref = read_ref(pool, base + 24)
        if next_ref.buffer_id != AC_STATE_MATCHES_POOL:
            break
        if next_ref.offset % 40:
            raise DecodeError("Aho-Corasick next-match reference is unaligned")
        index = next_ref.offset // 40
