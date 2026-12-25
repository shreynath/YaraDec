"""Phase 19.2 regressions for the code trailer and the dot-all flag."""

from __future__ import annotations

import tempfile
from pathlib import Path

import pytest

from yaradec.binary.format import CODE
from yaradec.binary.parser import parse_compiled_file
from yaradec.disassembler.decoder import disassemble
from yaradec.verification.compare import compare_match_observables

yara = pytest.importorskip("yara")


def _compiled_bytes(sources: dict[str, str]) -> bytes:
    rules = yara.compile(sources=sources)
    with tempfile.NamedTemporaryFile(suffix=".yarc") as stream:
        rules.save(stream.name)
        return Path(stream.name).read_bytes()


def _bodies(data: bytes) -> dict[str, list[str]]:
    arena = parse_compiled_file(data)
    instructions = disassemble(arena)
    halts = [item for item in instructions if item.name == "OP_HALT"]
    assert len(halts) == 1
    assert halts[0].offset == len(arena.section(CODE).data) - 1
    bodies: dict[str, list[str]] = {}
    cursor = 0
    while cursor < len(instructions):
        item = instructions[cursor]
        if item.name != "OP_INIT_RULE":
            cursor += 1
            continue
        end = next(
            index
            for index in range(cursor + 1, len(instructions))
            if instructions[index].name == "OP_MATCH_RULE"
        )
        # The rule index operand is the compiled index. Names come from the order
        # of OP_INIT_RULE, which follows the source order in this fixture.
        bodies[str(len(bodies))] = [entry.name for entry in instructions[cursor : end + 1]]
        cursor = end + 1
    assert "OP_HALT" not in {name for body in bodies.values() for name in body}
    return bodies


def test_compilation_order_does_not_put_halt_inside_a_rule() -> None:
    alpha = "rule Alpha { condition: true }"
    beta = "rule Beta { condition: true }"
    forward = _bodies(_compiled_bytes({"alpha.yar": alpha, "beta.yar": beta}))
    reverse = _bodies(_compiled_bytes({"beta.yar": beta, "alpha.yar": alpha}))
    assert forward == reverse


def test_dotall_flag_changes_a_newline_match_and_not_a_plain_match() -> None:
    with_flag = "rule R { strings: $a = /a.b/s condition: $a }"
    without_flag = "rule R { strings: $a = /a.b/ condition: $a }"
    report = compare_match_observables(
        with_flag,
        without_flag,
        [b"axb", b"a\nb"],
    )
    assert report.compile_error is None
    assert report.agreed == 1
    assert len(report.disagreements) == 1
    assert report.disagreements[0].sample_index == 1
