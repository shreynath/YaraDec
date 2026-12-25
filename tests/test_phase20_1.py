"""Fail-closed controls for the independent bounded 4.5.2 verifier model."""

from __future__ import annotations

import importlib.util
import struct
from pathlib import Path

import pytest

spec = importlib.util.spec_from_file_location(
    "phase20_1_proof", Path(__file__).resolve().parents[1] / "scripts/phase20_1_proof.py"
)
assert spec and spec.loader
proof = importlib.util.module_from_spec(spec)
spec.loader.exec_module(proof)

# Shape emitted by exact 4.5.2 for /a{1,5}b/: prolog, 0..3 frame,
# greedy optional epilog, suffix. The bytes are project-owned compiler controls.
CODE = bytes.fromhex("a261c30000030014000000a261c400000300feffffffc0000600a261a262ad")


def words(code: bytes) -> list[str]:
    return proof.language(code, 0)["words"]


def test_complete_bounded_language_and_stack() -> None:
    result = proof.language(CODE, 0)
    assert result["words"] == sorted((b"a" * n + b"b").hex() for n in range(1, 6))
    assert result["prefix_free"]
    assert result["path_count"] > len(result["words"])
    assert any(state[2] for path in result["ordered_paths"] for state in path["trace"])


def test_changed_literal_and_match_length_detected() -> None:
    changed = CODE.replace(b"\xa2b", b"\xa2c")
    assert words(CODE) != words(changed)
    assert words(CODE) != words(CODE[:-1] + b"\xa2c\xad")


def test_changed_repeat_bound_detected() -> None:
    changed = bytearray(CODE)
    struct.pack_into("<H", changed, 5, 4)
    struct.pack_into("<H", changed, 16, 4)
    assert words(CODE) != words(bytes(changed))


def test_changed_branch_target_detected() -> None:
    changed = bytearray(CODE)
    # The optional branch now skips the required suffix too.
    struct.pack_into("<h", changed, 24, 8)
    assert words(CODE) != words(bytes(changed))


def test_backward_instruction_and_direction_detected() -> None:
    forward = b"\xa2a\xa2b\xad"
    backward = b"\xa2b\xa2a\xad"
    assert words(forward) != words(backward)
    # A backward verifier starts before the atom, not at its first byte.
    assert words(b"\xad") == [""]
    assert words(backward) != words(b"\xad")


def test_uninitialized_stack_and_unsupported_opcode_rejected() -> None:
    with pytest.raises(AssertionError, match="initialized"):
        words(CODE[13:])
    with pytest.raises(AssertionError, match="unsupported"):
        words(b"\xa0\xad")


def test_changed_literal_fastpath_payload_detected() -> None:
    # The bridge requires exactly the payload language, not just LITERAL flag.
    forward = b"\xa2a\xa2b\xad"
    assert words(forward) == [b"ab".hex()]
    assert words(forward) != [b"a".hex()]
    assert words(forward) != [b"ac".hex()]
    assert words(b"\xa2x\xad") != [""]


def test_raw_literal_flag_change_is_not_silently_normalized() -> None:
    sections = [b""] * 12
    string = bytearray(56)
    struct.pack_into("<IIqIi", string, 0, 1024, 0, -1, 0, 0)
    sections[3] = bytes(string)
    offset = 6 + 12 * 12
    table = bytearray()
    for payload in sections:
        table.extend(struct.pack("<QI", offset, len(payload)))
        offset += len(payload)
    arena = b"YARA\x15\x0c" + bytes(table) + b"".join(sections)
    with pytest.raises(AssertionError):
        proof.verify_atoms(arena, {"index": 0, "flags": 0})


def test_graph_missing_branch_cannot_pass_evidence_binding() -> None:
    graph = proof.raw_graph(CODE, 0)
    assert len(graph) == 8
    assert graph != graph[:-1]
    changed = bytearray(CODE)
    struct.pack_into("<h", changed, 24, 8)
    assert graph != proof.raw_graph(bytes(changed), 0)
