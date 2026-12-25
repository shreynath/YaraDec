from __future__ import annotations

import struct
from pathlib import Path

import pytest

from tests.test_patterns import compile_source
from yaradec.errors import DecodeError
from yaradec.patterns.decoder import PatternInstruction
from yaradec.patterns.equivalence import compare_pattern_ir
from yaradec.patterns.graph import PatternExpr, build_pattern_graph
from yaradec.pipeline import recover_bytes
from yaradec.verification.compare import compare_match_observables

yara = pytest.importorskip("yara")


def _instruction(value: int, offset: int = 0) -> PatternExpr:
    return PatternExpr(
        "instruction",
        instruction=PatternInstruction(offset, 0xA2, "LITERAL", bytes([value])),
        provenance=(offset,),
    )


def _count_kind(value: dict[str, object], kind: str) -> int:
    children = value.get("children", [])
    nested = (
        sum(_count_kind(item, kind) for item in children if isinstance(item, dict))
        if isinstance(children, list)
        else 0
    )
    return int(value.get("kind") == kind) + nested


def test_dotall_regex_flag_is_reprinted() -> None:
    source = "rule R { strings: $a = /a.b/s condition: $a }"
    recovery = recover_bytes(compile_source(source))
    pattern = recovery.ruleset.rules[0].strings[0].source_pattern
    assert pattern is not None
    assert pattern.endswith("/s")
    assert not pattern.endswith("//s")


def test_nested_alternation_and_repetition_graphs_recover() -> None:
    source = (Path(__file__).parent / "fixtures" / "patterns_restricted.yar").read_text()
    recovery = recover_bytes(compile_source(source))
    by_name = {item.identifier: item for item in recovery.ruleset.rules[1].strings}
    nested = by_name["$nested_alt"]
    assert nested.source_pattern == "/pre(a|b(c|d))post/"
    assert nested.pattern_ir is not None
    assert _count_kind(nested.pattern_ir, "alternation") == 2
    assert {graph["direction"] for graph in nested.pattern_graphs} == {
        "forward",
        "backward",
    }
    for identifier in ("$star", "$plus", "$optional"):
        pattern = by_name[identifier]
        assert pattern.pattern_ir is not None
        assert _count_kind(pattern.pattern_ir, "repeat") == 1


def test_pattern_graph_rejects_invalid_branch_target() -> None:
    instructions = [
        PatternInstruction(0, 0xC0, "SPLIT_A", b"\x00\x10\x00"),
        PatternInstruction(4, 0xAD, "MATCH", b""),
    ]
    with pytest.raises(DecodeError, match="targets non-instruction"):
        build_pattern_graph(instructions, direction="forward")


def test_regular_language_equivalence_proves_and_finds_counterexample() -> None:
    left = _instruction(ord("a"))
    same = _instruction(ord("a"), offset=20)
    different = _instruction(ord("b"), offset=40)
    proven = compare_pattern_ir(left, same)
    assert proven.status == "proven_equivalent"
    unequal = compare_pattern_ir(left, different)
    assert unequal.status == "counterexample"
    assert unequal.counterexample in {b"a", b"b"}


def test_match_observables_detect_length_difference_with_same_rule_decision() -> None:
    original = "rule R { strings: $a = /a+/ condition: $a }"
    candidate = "rule R { strings: $a = /a/ condition: $a }"
    report = compare_match_observables(original, candidate, [b"aaa"])
    assert report.agreed == 0
    assert len(report.disagreements) == 1
    assert report.disagreements[0].original != report.disagreements[0].recovered


def test_recovered_graph_preserves_match_observables_on_boundaries() -> None:
    source = (Path(__file__).parent / "fixtures" / "patterns_restricted.yar").read_text()
    recovered = recover_bytes(compile_source(source)).source()
    samples = [
        b"preacpost",
        b"prebdpost",
        b"precpost",
        b"abef",
        b"abcdcdef",
        b"xyzq",
        b"xyzyzq",
        b"foobaz",
        b"foobarbaz",
    ]
    report = compare_match_observables(source, recovered, samples)
    assert report.compile_error is None
    assert report.disagreements == []


def test_bounded_nested_ungreedy_and_adjacent_repetitions_recover() -> None:
    source = (Path(__file__).parent / "fixtures" / "patterns_restricted.yar").read_text()
    recovery = recover_bytes(compile_source(source))
    assert recovery.complete
    by_name = {item.identifier: item for item in recovery.ruleset.rules[2].strings}
    for identifier in (
        "$bounded_literal",
        "$class_repeat",
        "$alternate_repeat",
        "$nested_repeat",
        "$ungreedy",
        "$adjacent",
        "$zero_lower",
    ):
        record = by_name[identifier]
        assert record.supported
        assert record.pattern_ir is not None
        assert _count_kind(record.pattern_ir, "repeat") >= 1
    ungreedy = by_name["$ungreedy"]
    assert ungreedy.source_pattern is not None and "?" in ungreedy.source_pattern
    assert any(graph["repetitions"] for graph in ungreedy.pattern_graphs)


def test_repetition_boundaries_and_observables_are_preserved() -> None:
    source = (Path(__file__).parent / "fixtures" / "patterns_restricted.yar").read_text()
    recovered = recover_bytes(compile_source(source)).source()
    samples = [
        b"abcd",
        b"abcbcd",
        b"abcbcbcbcd",
        b"abcbcbcbcbcd",
        b"xABCy",
        b"xABCDEy",
        b"xABCDEFy",
        b"pababq",
        b"pabcdq",
        b"uab abv",
        b"uababv",
        b"uababababv",
        b"ad",
        b"abcd",
        b"abcbcbcd",
    ]
    report = compare_match_observables(source, recovered, samples)
    assert report.compile_error is None
    assert report.disagreements == []


def test_decoder_uses_only_real_program_boundaries() -> None:
    sources = [
        (
            r"rule R { strings: $a = /\b\w+(:|\s-+>)\s%s(:%d)?\s\t"
            r"(\w+)?:\s%s\s\t(\w+)?:\s%s/ condition: $a }"
        ),
        (
            r"rule R { strings: $a = /(\beval[\t ]{0,500}\([^)]|"
            r"\bassert[\t ]{0,500}\([^)])/ nocase wide ascii condition: $a }"
        ),
    ]
    for source in sources:
        recovery = recover_bytes(compile_source(source))
        assert recovery.complete
        assert recovery.ruleset.strings[0].pattern_graphs


def test_pattern_graph_rejects_inconsistent_repeat_frame() -> None:
    instructions = [
        PatternInstruction(0, 0xC3, "REPEAT_START_GREEDY", struct.pack("<HHi", 1, 2, 20)),
        PatternInstruction(9, 0xA2, "LITERAL", b"a"),
        PatternInstruction(11, 0xC4, "REPEAT_END_GREEDY", struct.pack("<HHi", 1, 3, -2)),
        PatternInstruction(20, 0xAD, "MATCH", b""),
    ]
    with pytest.raises(DecodeError, match="inconsistent operands"):
        build_pattern_graph(instructions, direction="forward")


def test_difficult_scan_observables_survive_recovery() -> None:
    source = r'''
rule Directed_Observable_Semantics {
  strings:
    $greedy = /a.*b/
    $ungreedy = /a.*?b/
    $word = /\bcat\b/
    $start = /^MZ/
    $end = /END$/
    $wide = "AB" ascii wide
    $same1 = "AA"
    $same2 = "AA"
    $chain = { 01 02 03 04 [2-3] 01 02 03 04 }
  condition:
    any of them
}
'''
    recovery = recover_bytes(compile_source(source))
    assert recovery.complete
    samples = [
        b"a1b2b",
        b"cat scatter cat",
        b"MZtail",
        b"xMZtail",
        b"prefixEND",
        b"prefixENDx",
        b"AB\x00A\x00B\x00",
        b"AAAAA",
        b"\x01\x02\x03\x04xx\x01\x02\x03\x04",
        b"\x01\x02\x03\x04xxx\x01\x02\x03\x04",
    ]
    report = compare_match_observables(source, recovery.source(), samples)
    assert report.compile_error is None
    assert report.samples == len(samples)
    assert report.disagreements == []
