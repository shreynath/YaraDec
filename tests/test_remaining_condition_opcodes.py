"""Exact source constructs for recoverable formerly decoded-only opcodes."""

from __future__ import annotations

from pathlib import Path

from tests.test_patterns import compile_source
from yaradec.pipeline import recover_bytes
from yaradec.verification.compare import compare_sources


def test_compiler_emitted_remaining_condition_opcodes_round_trip() -> None:
    source = (
        Path(__file__).parent / "fixtures" / "remaining_condition_opcodes.yar"
    ).read_text()
    recovery = recover_bytes(compile_source(source))
    assert recovery.complete
    names = {item.name for item in recovery.instructions}
    assert {
        "OP_STR_TO_BOOL",
        "OP_MATCHES",
        "OP_OF_FOUND_IN",
        "OP_OF_FOUND_AT",
    } <= names
    recovered = recovery.source()
    assert '"nonempty"' in recovered
    assert '"abc" matches /a.c/' in recovered
    assert "any of ($a, $b) in (0..10)" in recovered
    assert "any of ($a, $b) at 0" in recovered
    samples = [b"", b"A", b"B", b"AB", b"0123456789A", b"xxxxxxxxxxxA"]
    agreement = compare_sources(source, recovered, samples)
    assert agreement.compile_error is None
    assert agreement.disagreements == []


def test_remaining_condition_opcode_ir_is_idempotent() -> None:
    source = (
        Path(__file__).parent / "fixtures" / "remaining_condition_opcodes.yar"
    ).read_text()
    first = recover_bytes(compile_source(source))
    second = recover_bytes(compile_source(first.source()))
    assert [item.expression for item in first.conditions.rules] == [
        item.expression for item in second.conditions.rules
    ]
